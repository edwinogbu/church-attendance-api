package config

import (
    "fmt"
    "log"
    "os"
    "strconv"
    "time"

    "github.com/joho/godotenv"
)

type Config struct {
    Server   ServerConfig
    Database DatabaseConfig
    JWT      JWTConfig
    Security SecurityConfig
    Email    EmailConfig
    Redis    RedisConfig
    CORS     CORSConfig
    Logging  LoggingConfig
}

type ServerConfig struct {
    Port            string
    Timeout         time.Duration
    MaxHeaderBytes  int
    Environment     string
}

type DatabaseConfig struct {
    Host            string
    Port            string
    User            string
    Password        string
    DBName          string
    SSLMode         string
    MaxConnections  int
    MaxIdleConns    int
    ConnMaxLifetime time.Duration
}

type JWTConfig struct {
    Secret          []byte
    RefreshSecret   []byte
    AccessExpiry    time.Duration
    RefreshExpiry   time.Duration
    Issuer          string
}

type SecurityConfig struct {
    BcryptCost       int
    OTPLength        int
    OTPExpiry        time.Duration
    RateLimit        int
    RateLimitDur     time.Duration
    MaxFileSize      int64
}

type EmailConfig struct {
    SMTPHost    string
    SMTPPort    int
    SMTPUser    string
    SMTPPass    string
    FromEmail   string
}

type RedisConfig struct {
    Host        string
    Port        string
    Password    string
    DB          int
}

type CORSConfig struct {
    AllowedOrigins []string
    AllowedMethods []string
    AllowedHeaders []string
}

type LoggingConfig struct {
    Level   string
    Output  string
}

func LoadConfig() (*Config, error) {
    if err := godotenv.Load(); err != nil {
        log.Println("No .env file found, using environment variables")
    }

    return &Config{
        Server: ServerConfig{
            Port:           getEnv("SERVER_PORT", "8080"),
            Timeout:        time.Duration(getEnvAsInt("SERVER_TIMEOUT", 30)) * time.Second,
            MaxHeaderBytes: getEnvAsInt("SERVER_MAX_HEADER_BYTES", 1048576),
            Environment:    getEnv("ENVIRONMENT", "development"),
        },
        Database: DatabaseConfig{
            Host:            getEnv("DB_HOST", "localhost"),
            Port:            getEnv("DB_PORT", "5432"),
            User:            getEnv("DB_USER", "postgres"),
            Password:        getEnv("DB_PASSWORD", ""),
            DBName:          getEnv("DB_NAME", "church_db"),
            SSLMode:         getEnv("DB_SSL_MODE", "disable"),
            MaxConnections:  getEnvAsInt("DB_MAX_CONNECTIONS", 50),
            MaxIdleConns:    getEnvAsInt("DB_MAX_IDLE_CONNECTIONS", 10),
            ConnMaxLifetime: time.Duration(getEnvAsInt("DB_CONN_MAX_LIFETIME", 3600)) * time.Second,
        },
        JWT: JWTConfig{
            Secret:        []byte(getEnv("JWT_SECRET", "default-secret-key-change")),
            RefreshSecret: []byte(getEnv("JWT_REFRESH_SECRET", "default-refresh-key-change")),
            AccessExpiry:  time.Duration(getEnvAsInt("JWT_ACCESS_EXPIRY", 15)) * time.Minute,
            RefreshExpiry: time.Duration(getEnvAsInt("JWT_REFRESH_EXPIRY", 168)) * time.Hour,
            Issuer:        getEnv("JWT_ISSUER", "church-api"),
        },
        Security: SecurityConfig{
            BcryptCost:   getEnvAsInt("BCRYPT_COST", 12),
            OTPLength:    getEnvAsInt("OTP_LENGTH", 6),
            OTPExpiry:    time.Duration(getEnvAsInt("OTP_EXPIRY", 10)) * time.Minute,
            RateLimit:    getEnvAsInt("RATE_LIMIT", 100),
            RateLimitDur: time.Duration(getEnvAsInt("RATE_LIMIT_DURATION", 60)) * time.Second,
            MaxFileSize:  int64(getEnvAsInt("MAX_FILE_SIZE", 10)) * 1024 * 1024,
        },
        Email: EmailConfig{
            SMTPHost:  getEnv("SMTP_HOST", "smtp.gmail.com"),
            SMTPPort:  getEnvAsInt("SMTP_PORT", 587),
            SMTPUser:  getEnv("SMTP_USER", ""),
            SMTPPass:  getEnv("SMTP_PASSWORD", ""),
            FromEmail: getEnv("SMTP_FROM", "church@noreply.com"),
        },
        Redis: RedisConfig{
            Host:     getEnv("REDIS_HOST", "localhost"),
            Port:     getEnv("REDIS_PORT", "6379"),
            Password: getEnv("REDIS_PASSWORD", ""),
            DB:       getEnvAsInt("REDIS_DB", 0),
        },
        CORS: CORSConfig{
            AllowedOrigins: getEnvAsSlice("ALLOWED_ORIGINS", []string{"http://localhost:3000"}),
            AllowedMethods: getEnvAsSlice("ALLOWED_METHODS", []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}),
            AllowedHeaders: getEnvAsSlice("ALLOWED_HEADERS", []string{"Accept", "Content-Type", "Content-Length", "Accept-Encoding", "Authorization"}),
        },
        Logging: LoggingConfig{
            Level:  getEnv("LOG_LEVEL", "info"),
            Output: getEnv("LOG_OUTPUT", "./logs/app.log"),
        },
    }, nil
}

// Helper functions
func getEnv(key, defaultValue string) string {
    if value := os.Getenv(key); value != "" {
        return value
    }
    return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
    if value := os.Getenv(key); value != "" {
        if intVal, err := strconv.Atoi(value); err == nil {
            return intVal
        }
    }
    return defaultValue
}

func getEnvAsSlice(key string, defaultValue []string) []string {
    if value := os.Getenv(key); value != "" {
        return splitAndTrim(value, ",")
    }
    return defaultValue
}

func splitAndTrim(s, sep string) []string {
    var result []string
    for _, item := range strings.Split(s, sep) {
        trimmed := strings.TrimSpace(item)
        if trimmed != "" {
            result = append(result, trimmed)
        }
    }
    return result
}