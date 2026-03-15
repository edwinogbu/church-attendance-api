package middleware

import (
    "net"
    "net/http"
    "strings"
    "sync"
    "time"

    "github.com/ulule/limiter/v3"
    "github.com/ulule/limiter/v3/drivers/store/memory"
    "golang.org/x/time/rate"
)

// Rate Limiter
type RateLimiter struct {
    limiter *limiter.Limiter
}

func NewRateLimiter(limit int64, period time.Duration) *RateLimiter {
    rateLimit := limiter.Rate{
        Period: period,
        Limit:  limit,
    }
    store := memory.NewStore()
    instance := limiter.New(store, rateLimit)
    
    return &RateLimiter{
        limiter: instance,
    }
}

func (rl *RateLimiter) RateLimit(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        // Get client IP
        ip := getClientIP(r)
        
        // Apply rate limit
        context, err := rl.limiter.Get(r.Context(), ip)
        if err != nil {
            http.Error(w, "Internal Server Error", http.StatusInternalServerError)
            return
        }

        // Set rate limit headers
        w.Header().Set("X-RateLimit-Limit", rl.limiter.Rate().Limit.String())
        w.Header().Set("X-RateLimit-Remaining", context.Remaining.String())
        w.Header().Set("X-RateLimit-Reset", context.Reset.String())

        if context.Reached {
            http.Error(w, "Rate limit exceeded", http.StatusTooManyRequests)
            return
        }

        next.ServeHTTP(w, r)
    }
}

// Security Headers Middleware
func SecurityHeaders(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        // Security headers
        w.Header().Set("X-Content-Type-Options", "nosniff")
        w.Header().Set("X-Frame-Options", "DENY")
        w.Header().Set("X-XSS-Protection", "1; mode=block")
        w.Header().Set("Content-Security-Policy", "default-src 'self'")
        w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
        w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")
        
        // Remove server fingerprinting
        w.Header().Del("Server")
        
        next.ServeHTTP(w, r)
    }
}

// CORS Middleware
func CORS(allowedOrigins, allowedMethods, allowedHeaders []string) func(http.HandlerFunc) http.HandlerFunc {
    return func(next http.HandlerFunc) http.HandlerFunc {
        return func(w http.ResponseWriter, r *http.Request) {
            origin := r.Header.Get("Origin")
            
            // Check if origin is allowed
            for _, allowedOrigin := range allowedOrigins {
                if allowedOrigin == "*" || allowedOrigin == origin {
                    w.Header().Set("Access-Control-Allow-Origin", origin)
                    break
                }
            }

            w.Header().Set("Access-Control-Allow-Methods", strings.Join(allowedMethods, ", "))
            w.Header().Set("Access-Control-Allow-Headers", strings.Join(allowedHeaders, ", "))
            w.Header().Set("Access-Control-Allow-Credentials", "true")
            w.Header().Set("Access-Control-Max-Age", "86400")

            // Handle preflight requests
            if r.Method == http.MethodOptions {
                w.WriteHeader(http.StatusNoContent)
                return
            }

            next.ServeHTTP(w, r)
        }
    }
}

// Request ID Middleware
func RequestID(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        requestID := r.Header.Get("X-Request-ID")
        if requestID == "" {
            requestID = generateRequestID()
        }
        
        w.Header().Set("X-Request-ID", requestID)
        
        // Add to context
        ctx := context.WithValue(r.Context(), "request_id", requestID)
        next.ServeHTTP(w, r.WithContext(ctx))
    }
}

// Logging Middleware
func Logging(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        start := time.Now()
        
        // Capture response
        wrapped := &responseWriter{ResponseWriter: w, statusCode: http.StatusOK}
        
        next.ServeHTTP(wrapped, r)
        
        // Log request
        duration := time.Since(start)
        log.Printf(
            "[%s] %s %s %d %v %s",
            r.Context().Value("request_id"),
            r.Method,
            r.URL.Path,
            wrapped.statusCode,
            duration,
            r.UserAgent(),
        )
    }
}

// Recovery Middleware
func Recovery(next http.HandlerFunc) http.HandlerFunc {
    return func(w http.ResponseWriter, r *http.Request) {
        defer func() {
            if err := recover(); err != nil {
                // Log the panic
                log.Printf("Panic recovered: %v", err)
                
                // Return internal server error
                http.Error(w, "Internal Server Error", http.StatusInternalServerError)
            }
        }()
        
        next.ServeHTTP(w, r)
    }
}

// Request Size Limiter
func MaxBodySize(maxSize int64) func(http.HandlerFunc) http.HandlerFunc {
    return func(next http.HandlerFunc) http.HandlerFunc {
        return func(w http.ResponseWriter, r *http.Request) {
            r.Body = http.MaxBytesReader(w, r.Body, maxSize)
            next.ServeHTTP(w, r)
        }
    }
}

// Helper functions
func getClientIP(r *http.Request) string {
    // Check forwarded headers
    if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
        return strings.Split(forwarded, ",")[0]
    }
    if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
        return realIP
    }
    
    // Fallback to remote address
    ip, _, err := net.SplitHostPort(r.RemoteAddr)
    if err != nil {
        return r.RemoteAddr
    }
    return ip
}

func generateRequestID() string {
    return fmt.Sprintf("%d-%d", time.Now().UnixNano(), rand.Int63())
}

type responseWriter struct {
    http.ResponseWriter
    statusCode int
}

func (rw *responseWriter) WriteHeader(code int) {
    rw.statusCode = code
    rw.ResponseWriter.WriteHeader(code)
}