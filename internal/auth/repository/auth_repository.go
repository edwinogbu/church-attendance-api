package repository

import (
    "context"
    "database/sql"
    "errors"
    "fmt"
    "time"

    "github.com/google/uuid"
    "github.com/jmoiron/sqlx"
    "github.com/redis/go-redis/v9"
    "your-project/internal/models"
)

var (
    ErrUserNotFound      = errors.New("user not found")
    ErrEmailExists       = errors.New("email already exists")
    ErrInvalidCredentials = errors.New("invalid credentials")
    ErrSessionNotFound   = errors.New("session not found")
)

type AuthRepository interface {
    // User operations
    CreateUser(ctx context.Context, user *models.User) error
    GetUserByEmail(ctx context.Context, email string) (*models.User, error)
    GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error)
    UpdateUser(ctx context.Context, user *models.User) error
    DeleteUser(ctx context.Context, id uuid.UUID) error
    IncrementLoginAttempts(ctx context.Context, userID uuid.UUID) error
    ResetLoginAttempts(ctx context.Context, userID uuid.UUID) error
    LockUserAccount(ctx context.Context, userID uuid.UUID, duration time.Duration) error
    
    // Session operations
    CreateSession(ctx context.Context, session *models.UserSession) error
    GetSessionByToken(ctx context.Context, token string) (*models.UserSession, error)
    DeleteSession(ctx context.Context, sessionID uuid.UUID) error
    DeleteUserSessions(ctx context.Context, userID uuid.UUID) error
    GetUserSessions(ctx context.Context, userID uuid.UUID) ([]models.UserSession, error)
    
    // OTP operations
    CreateOTP(ctx context.Context, otp *models.OTP) error
    GetOTP(ctx context.Context, userID uuid.UUID, code, otpType string) (*models.OTP, error)
    VerifyOTP(ctx context.Context, otpID uuid.UUID) error
    InvalidateOTPs(ctx context.Context, userID uuid.UUID, otpType string) error
    IncrementOTPAttempts(ctx context.Context, otpID uuid.UUID) error
}

type authRepository struct {
    db          *sqlx.DB
    redis       *redis.Client
    cachePrefix string
    cacheTTL    time.Duration
}

func NewAuthRepository(db *sqlx.DB, redis *redis.Client) AuthRepository {
    return &authRepository{
        db:          db,
        redis:       redis,
        cachePrefix: "user:",
        cacheTTL:    10 * time.Minute,
    }
}

// User Operations
func (r *authRepository) CreateUser(ctx context.Context, user *models.User) error {
    query := `
        INSERT INTO users (
            id, email, password_hash, first_name, last_name, 
            phone_number, role, status, email_verified, phone_verified,
            created_at, updated_at
        ) VALUES (
            $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12
        )
    `
    
    _, err := r.db.ExecContext(ctx, query,
        user.ID, user.Email, user.PasswordHash, user.FirstName, user.LastName,
        user.PhoneNumber, user.Role, user.Status, user.EmailVerified, user.PhoneVerified,
        user.CreatedAt, user.UpdatedAt,
    )
    
    if err != nil {
        // Check for duplicate email
        if isDuplicateKeyError(err) {
            return ErrEmailExists
        }
        return fmt.Errorf("failed to create user: %w", err)
    }
    
    return nil
}

func (r *authRepository) GetUserByEmail(ctx context.Context, email string) (*models.User, error) {
    // Check cache first
    cacheKey := r.cachePrefix + "email:" + email
    var user models.User
    
    err := r.redis.Get(ctx, cacheKey).Scan(&user)
    if err == nil {
        return &user, nil
    }

    query := `
        SELECT id, email, password_hash, first_name, last_name, phone_number,
               role, status, email_verified, phone_verified, last_login_at,
               login_attempts, locked_until, two_factor_secret, two_factor_enabled,
               profile_picture, created_at, updated_at, deleted_at
        FROM users 
        WHERE email = $1 AND deleted_at IS NULL
    `
    
    err = r.db.GetContext(ctx, &user, query, email)
    if err != nil {
        if errors.Is(err, sql.ErrNoRows) {
            return nil, ErrUserNotFound
        }
        return nil, fmt.Errorf("failed to get user: %w", err)
    }
    
    // Cache the result
    r.redis.Set(ctx, cacheKey, user, r.cacheTTL)
    
    return &user, nil
}

func (r *authRepository) GetUserByID(ctx context.Context, id uuid.UUID) (*models.User, error) {
    // Check cache first
    cacheKey := r.cachePrefix + id.String()
    var user models.User
    
    err := r.redis.Get(ctx, cacheKey).Scan(&user)
    if err == nil {
        return &user, nil
    }

    query := `
        SELECT id, email, password_hash, first_name, last_name, phone_number,
               role, status, email_verified, phone_verified, last_login_at,
               login_attempts, locked_until, two_factor_secret, two_factor_enabled,
               profile_picture, created_at, updated_at, deleted_at
        FROM users 
        WHERE id = $1 AND deleted_at IS NULL
    `
    
    err = r.db.GetContext(ctx, &user, query, id)
    if err != nil {
        if errors.Is(err, sql.ErrNoRows) {
            return nil, ErrUserNotFound
        }
        return nil, fmt.Errorf("failed to get user: %w", err)
    }
    
    // Cache the result
    r.redis.Set(ctx, cacheKey, user, r.cacheTTL)
    
    return &user, nil
}

func (r *authRepository) UpdateUser(ctx context.Context, user *models.User) error {
    query := `
        UPDATE users 
        SET email = $2, password_hash = $3, first_name = $4, last_name = $5,
            phone_number = $6, role = $7, status = $8, email_verified = $9,
            phone_verified = $10, last_login_at = $11, login_attempts = $12,
            locked_until = $13, two_factor_secret = $14, two_factor_enabled = $15,
            profile_picture = $16, updated_at = $17
        WHERE id = $1 AND deleted_at IS NULL
    `
    
    result, err := r.db.ExecContext(ctx, query,
        user.ID, user.Email, user.PasswordHash, user.FirstName, user.LastName,
        user.PhoneNumber, user.Role, user.Status, user.EmailVerified,
        user.PhoneVerified, user.LastLoginAt, user.LoginAttempts, user.LockedUntil,
        user.TwoFactorSecret, user.TwoFactorEnabled, user.ProfilePicture, user.UpdatedAt,
    )
    
    if err != nil {
        return fmt.Errorf("failed to update user: %w", err)
    }
    
    rowsAffected, _ := result.RowsAffected()
    if rowsAffected == 0 {
        return ErrUserNotFound
    }
    
    // Invalidate cache
    cacheKey := r.cachePrefix + user.ID.String()
    r.redis.Del(ctx, cacheKey)
    r.redis.Del(ctx, r.cachePrefix+"email:"+user.Email)
    
    return nil
}

// Session Operations
func (r *authRepository) CreateSession(ctx context.Context, session *models.UserSession) error {
    query := `
        INSERT INTO user_sessions (id, user_id, refresh_token, user_agent, client_ip, expires_at, created_at)
        VALUES ($1, $2, $3, $4, $5, $6, $7)
    `
    
    _, err := r.db.ExecContext(ctx, query,
        session.ID, session.UserID, session.RefreshToken, session.UserAgent,
        session.ClientIP, session.ExpiresAt, session.CreatedAt,
    )
    
    if err != nil {
        return fmt.Errorf("failed to create session: %w", err)
    }
    
    return nil
}

func (r *authRepository) GetSessionByToken(ctx context.Context, token string) (*models.UserSession, error) {
    query := `
        SELECT id, user_id, refresh_token, user_agent, client_ip, expires_at, created_at
        FROM user_sessions 
        WHERE refresh_token = $1 AND expires_at > NOW()
    `
    
    var session models.UserSession
    err := r.db.GetContext(ctx, &session, query, token)
    if err != nil {
        if errors.Is(err, sql.ErrNoRows) {
            return nil, ErrSessionNotFound
        }
        return nil, fmt.Errorf("failed to get session: %w", err)
    }
    
    return &session, nil
}

func (r *authRepository) GetUserSessions(ctx context.Context, userID uuid.UUID) ([]models.UserSession, error) {
    query := `
        SELECT id, user_id, refresh_token, user_agent, client_ip, expires_at, created_at
        FROM user_sessions 
        WHERE user_id = $1 AND expires_at > NOW()
        ORDER BY created_at DESC
    `
    
    var sessions []models.UserSession
    err := r.db.SelectContext(ctx, &sessions, query, userID)
    if err != nil {
        return nil, fmt.Errorf("failed to get user sessions: %w", err)
    }
    
    return sessions, nil
}

// OTP Operations
func (r *authRepository) CreateOTP(ctx context.Context, otp *models.OTP) error {
    // Invalidate old OTPs first
    r.InvalidateOTPs(ctx, otp.UserID, otp.Type)
    
    query := `
        INSERT INTO otps (id, user_id, code, type, expires_at, created_at)
        VALUES ($1, $2, $3, $4, $5, $6)
    `
    
    _, err := r.db.ExecContext(ctx, query,
        otp.ID, otp.UserID, otp.Code, otp.Type, otp.ExpiresAt, otp.CreatedAt,
    )
    
    if err != nil {
        return fmt.Errorf("failed to create OTP: %w", err)
    }
    
    return nil
}

func (r *authRepository) GetOTP(ctx context.Context, userID uuid.UUID, code, otpType string) (*models.OTP, error) {
    query := `
        SELECT id, user_id, code, type, attempts, expires_at, verified, created_at
        FROM otps 
        WHERE user_id = $1 AND code = $2 AND type = $3 
              AND expires_at > NOW() AND verified = false
        ORDER BY created_at DESC
        LIMIT 1
    `
    
    var otp models.OTP
    err := r.db.GetContext(ctx, &otp, query, userID, code, otpType)
    if err != nil {
        if errors.Is(err, sql.ErrNoRows) {
            return nil, errors.New("invalid or expired OTP")
        }
        return nil, fmt.Errorf("failed to get OTP: %w", err)
    }
    
    return &otp, nil
}

// Helper functions
func isDuplicateKeyError(err error) bool {
    // Check for PostgreSQL duplicate key error
    return err != nil && strings.Contains(err.Error(), "duplicate key value violates unique constraint")
}