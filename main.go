package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"

	"google.golang.org/api/idtoken"
)

// Struktur request body dari frontend
type LoginRequest struct {
	IDToken string `json:"id_token"`
}

// Struktur data user yang akan dikembalikan ke frontend
type UserProfile struct {
	Name    string `json:"name"`
	Email   string `json:"email"`
	Picture string `json:"picture"`
}

func main() {
	// Membaca port dari environment (Berguna untuk deploy di Domcloud/Alwaysdata)
	port := os.Getenv("PORT")
	if port == "" {
		port = "8080"
	}

	mux := http.NewServeMux()
	
	// Route untuk proses validasi login google
	mux.HandleFunc("/api/auth/google", handleGoogleAuth)

	// Membungkus mux dengan CORS Middleware agar bisa di fetch dari Github Pages
	handler := corsMiddleware(mux)

	log.Printf("Server backend berjalan di http://localhost:%s\n", port)
	if err := http.ListenAndServe(":"+port, handler); err != nil {
		log.Fatalf("Gagal menjalankan server: %v", err)
	}
}

func handleGoogleAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "Bad request", http.StatusBadRequest)
		return
	}

	// PROSES VERIFIKASI KEAMANAN:
	// Memvalidasi ID Token menggunakan Google Public Keys secara langsung.
	// Parameter ketiga adalah Client ID. Diisi "" untuk mem-bypass pengecekan spesifik Client ID saat development.
	// Di Production, selalu ganti "" dengan Google Client ID Asli Anda agar token dari aplikasi lain ditolak!
	payload, err := idtoken.Validate(context.Background(), req.IDToken, "458551991113-ee04o4b755020fvhbp5safatgq278rkk.apps.googleusercontent.com")
	if err != nil {
		log.Printf("Token tidak valid: %v\n", err)
		http.Error(w, "Unauthorized: Invalid token", http.StatusUnauthorized)
		return
	}

	// Jika sampai ke baris ini, berarti token Valid dan asli dari Google.
	// Ambil data user dari payload (claims)
	user := UserProfile{
		Name:    getStringClaim(payload.Claims, "name"),
		Email:   getStringClaim(payload.Claims, "email"),
		Picture: getStringClaim(payload.Claims, "picture"),
	}

	// Mengirim respon sukses ke frontend
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]interface{}{
		"status":  "success",
		"message": "Login berhasil diverifikasi oleh Backend",
		"data":    user,
	})
}

// Helper untuk membaca nilai claim sebagai string dengan aman
func getStringClaim(claims map[string]interface{}, key string) string {
	if val, ok := claims[key]; ok {
		if str, ok := val.(string); ok {
			return str
		}
	}
	return ""
}

// Middleware CORS untuk mengizinkan request dari frontend (beda port / beda domain)
func corsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*") // Izinkan dari mana saja (Ganti dengan URL Github Pages di Production)
		w.Header().Set("Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")

		// Browser akan mengirimkan request OPTIONS (preflight) sebelum action POST/PUT. 
		// Maka harus kita tangkap dan balas OK.
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusOK)
			return
		}

		next.ServeHTTP(w, r)
	})
}
