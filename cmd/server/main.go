package main

import (
    "context"
    "fmt"
    "log"
    "net/http"
    "os"
    "os/signal"
    "syscall"
    "time"

    "github.com/go-chi/chi/v5"
    "github.com/go-chi/chi/v5/middleware"
    "github.com/redis/go-redis/v9"
    "github.com/rs/cors"
    "golang.org/x/time/rate"
    
    "your-project/config"
    "your-project/internal/auth/handler"
    "your-project/internal/auth/repository"
    "your-project/internal/auth/service"
    "your-project/internal/middleware"
    "your-project/internal/utils"
    "your-project/pkg/database"
)

func main() {
    // Load configuration
    cfg, err := config.LoadConfig()
    if err != nil {
        log.Fatal("Failed to load config:", err)
    }

    // Initialize logger
    logger := utils.NewLogger(cfg.Logging)

    // Connect to database
    db, err := database.NewPostgresConnection(&cfg.Database)
    if err != nil {
        logger.Fatal("Failed to connect to database", "error", err)
    }
    defer db.Close()

    // Connect to Redis
    redisClient := redis.NewClient(&redis.Options{
        Addr:     fmt.Sprintf("%s:%s", cfg.Redis.Host, cfg.Redis.Port),
        Password: cfg.Redis.Password,
        DB:       cfg.Redis.DB,
    })

    if err := redisClient.Ping(context.Background()).Err(); err != nil {
        logger.Fatal("Failed to connect to Redis", "error", err)
    }

    // Initialize utilities
    jwtManager := utils.NewJWTManager(&cfg.JWT)
    hashManager := utils.NewHashManager(cfg.Security.BcryptCost)
    otpManager := utils.NewOTPManager(cfg.Security.OTPLength, cfg.Security.OTPExpiry)
    emailSender := utils.NewEmailSender(&cfg.Email, logger)

    // Initialize repositories
    authRepo := repository.NewAuthRepository(db.DB, redisClient)

    // Initialize services
    authService := service.NewAuthService(
        authRepo,
        jwtManager,
        cfg,
        emailSender,
        hashManager,
        otpManager,
    )

    // Initialize handlers
    authHandler := handler.NewAuthHandler(authService)

    // Initialize rate limiter
    rateLimiter := middleware.NewRateLimiter(
        int64(cfg.Security.RateLimit),
        cfg.Security.RateLimitDur,
    )

    // Setup router
    r := chi.NewRouter()

    // Global middleware
    r.Use(middleware.RequestID)
    r.Use(middleware.RealIP)
    r.Use(middleware.Logger)
    r.Use(middleware.Recoverer)
    r.Use(middleware.Timeout(cfg.Server.Timeout))
    r.Use(middleware.MaxBytes(cfg.Server.MaxHeaderBytes))
    
    // Custom security middleware
    r.Use(middleware.SecurityHeaders)
    r.Use(middleware.CORS(
        cfg.CORS.AllowedOrigins,
        cfg.CORS.AllowedMethods,
        cfg.CORS.AllowedHeaders,
    ))
    r.Use(rateLimiter.RateLimit)

    // Health check endpoint
    r.Get("/health", func(w http.ResponseWriter, r *http.Request) {
        health := map[string]interface{}{
            "status": "healthy",
            "timestamp": time.Now(),
            "database": db.Health(),
        }
        utils.NewResponseHandler().Success(w, http.StatusOK, "Service is healthy", health)
    })

    // API routes
    r.Route("/api/v1", func(r chi.Router) {
        // Public auth routes
        r.Route("/auth", func(r chi.Router) {
            r.Post("/register", authHandler.Register)
            r.Post("/login", authHandler.Login)
            r.Post("/refresh", authHandler.RefreshToken)
            r.Post("/verify/send", authHandler.SendVerificationOTP)
            r.Post("/verify/email", authHandler.VerifyEmail)
            r.Post("/password/forgot", authHandler.ForgotPassword)
            r.Post("/password/reset", authHandler.ResetPassword)
            
            // Protected auth routes
            r.Group(func(r chi.Router) {
                r.Use(middleware.AuthMiddleware(jwtManager))
                r.Post("/logout", authHandler.Logout)
                r.Post("/password/change", authHandler.ChangePassword)
                r.Post("/2fa/generate", authHandler.Generate2FA)
                r.Post("/2fa/enable", authHandler.Enable2FA)
                r.Get("/sessions", authHandler.GetSessions)
                r.Delete("/sessions/{sessionId}", authHandler.RevokeSession)
                r.Delete("/sessions", authHandler.RevokeAllSessions)
            })
        })

        // Protected API routes (require authentication)
        r.Group(func(r chi.Router) {
            r.Use(middleware.AuthMiddleware(jwtManager))
            
            // Add your other API routes here
            // r.Route("/members", memberHandler.Routes)
            // r.Route("/attendance", attendanceHandler.Routes)
            // r.Route("/reports", reportHandler.Routes)
        })
    })

    // Create server
    server := &http.Server{
        Addr:         ":" + cfg.Server.Port,
        Handler:      r,
        ReadTimeout:  15 * time.Second,
        WriteTimeout: 15 * time.Second,
        IdleTimeout:  60 * time.Second,
    }

    // Start server in a goroutine
    go func() {
        logger.Info("Server starting", "port", cfg.Server.Port, "env", cfg.Server.Environment)
        if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
            logger.Fatal("Server failed to start", "error", err)
        }
    }()

    // Graceful shutdown
    quit := make(chan os.Signal, 1)
    signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
    <-quit
    logger.Info("Shutting down server...")

    ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
    defer cancel()

    if err := server.Shutdown(ctx); err != nil {
        logger.Fatal("Server forced to shutdown", "error", err)
    }

    logger.Info("Server exited")
}