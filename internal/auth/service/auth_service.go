package service

import (
    "context"
    "crypto/rand"
    "encoding/base32"
    "errors"
    "fmt"
    "strings"
    "time"

    "github.com/google/uuid"
    "github.com/pquerna/otp/totp"
    "golang.org/x/crypto/bcrypt"
    "your-project/config"
    "your-project/internal/auth/dto"
    "your-project/internal/auth/repository"
    "your-project/internal/models"
    "your-project/internal/utils"
)

type AuthService interface {
    // Authentication
    Register(ctx context.Context, req *dto.RegisterRequest) (*dto.AuthResponse, error)
    Login(ctx context.Context, req *dto.LoginRequest, userAgent, clientIP string) (*dto.AuthResponse, error)
    Logout(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID) error
    RefreshToken(ctx context.Context, req *dto.RefreshTokenRequest) (*dto.AuthResponse, error)
    
    // Email/Phone Verification
    SendVerificationOTP(ctx context.Context, email string) error
    VerifyEmail(ctx context.Context, req *dto.VerifyOTPRequest) error
    SendPhoneOTP(ctx context.Context, userID uuid.UUID, phoneNumber string) error
    VerifyPhone(ctx context.Context, req *dto.VerifyOTPRequest) error
    
    // Password Management
    ForgotPassword(ctx context.Context, req *dto.ForgotPasswordRequest) error
    ResetPassword(ctx context.Context, req *dto.ResetPasswordRequest) error
    ChangePassword(ctx context.Context, userID uuid.UUID, req *dto.ChangePasswordRequest) error
    
    // 2FA
    Generate2FASecret(ctx context.Context, userID uuid.UUID) (*dto.TwoFactorResponse, error)
    Enable2FA(ctx context.Context, userID uuid.UUID, req *dto.Enable2FARequest) error
    Disable2FA(ctx context.Context, userID uuid.UUID, code string) error
    Validate2FA(ctx context.Context, userID uuid.UUID, code string) (bool, error)
    
    // Session Management
    GetSessions(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) ([]dto.SessionResponse, error)
    RevokeSession(ctx context.Context, userID uuid.UUID, sessionID uuid.UUID) error
    RevokeAllSessions(ctx context.Context, userID uuid.UUID, exceptSessionID uuid.UUID) error
}

type authService struct {
    repo        repository.AuthRepository
    jwtManager  *utils.JWTManager
    config      *config.Config
    emailSender *utils.EmailSender
    hashManager *utils.HashManager
    otpManager  *utils.OTPManager
}

func NewAuthService(
    repo repository.AuthRepository,
    jwtManager *utils.JWTManager,
    cfg *config.Config,
    emailSender *utils.EmailSender,
    hashManager *utils.HashManager,
    otpManager *utils.OTPManager,
) AuthService {
    return &authService{
        repo:        repo,
        jwtManager:  jwtManager,
        config:      cfg,
        emailSender: emailSender,
        hashManager: hashManager,
        otpManager:  otpManager,
    }
}

// Register handles user registration
func (s *authService) Register(ctx context.Context, req *dto.RegisterRequest) (*dto.AuthResponse, error) {
    // Check if user already exists
    existingUser, err := s.repo.GetUserByEmail(ctx, req.Email)
    if err == nil && existingUser != nil {
        return nil, errors.New("email already registered")
    }

    // Hash password
    hashedPassword, err := s.hashManager.HashPassword(req.Password)
    if err != nil {
        return nil, fmt.Errorf("failed to hash password: %w", err)
    }

    // Create user
    now := time.Now()
    user := &models.User{
        ID:            uuid.New(),
        Email:         req.Email,
        PasswordHash:  hashedPassword,
        FirstName:     req.FirstName,
        LastName:      req.LastName,
        PhoneNumber:   req.PhoneNumber,
        Role:          models.RoleMember,
        Status:        models.StatusPending,
        EmailVerified: false,
        PhoneVerified: false,
        CreatedAt:     now,
        UpdatedAt:     now,
    }

    if err := s.repo.CreateUser(ctx, user); err != nil {
        return nil, fmt.Errorf("failed to create user: %w", err)
    }

    // Send verification email
    if err := s.SendVerificationOTP(ctx, user.Email); err != nil {
        // Log error but don't fail registration
        fmt.Printf("Failed to send verification email: %v\n", err)
    }

    // Generate tokens
    return s.generateAuthResponse(ctx, user, "", "")
}

// Login handles user authentication
func (s *authService) Login(ctx context.Context, req *dto.LoginRequest, userAgent, clientIP string) (*dto.AuthResponse, error) {
    // Get user
    user, err := s.repo.GetUserByEmail(ctx, req.Email)
    if err != nil {
        if errors.Is(err, repository.ErrUserNotFound) {
            return nil, errors.New("invalid credentials")
        }
        return nil, fmt.Errorf("failed to get user: %w", err)
    }

    // Check if account is locked
    if user.LockedUntil != nil && user.LockedUntil.After(time.Now()) {
        return nil, fmt.Errorf("account is locked until %v", user.LockedUntil)
    }

    // Verify password
    if err := s.hashManager.ComparePassword(user.PasswordHash, req.Password); err != nil {
        // Increment login attempts
        user.LoginAttempts++
        if user.LoginAttempts >= 5 {
            lockDuration := 15 * time.Minute
            s.repo.LockUserAccount(ctx, user.ID, lockDuration)
        }
        s.repo.UpdateUser(ctx, user)
        
        return nil, errors.New("invalid credentials")
    }

    // Reset login attempts
    user.LoginAttempts = 0
    user.LockedUntil = nil
    now := time.Now()
    user.LastLoginAt = &now
    user.UpdatedAt = now
    s.repo.UpdateUser(ctx, user)

    // Check if 2FA is enabled
    if user.TwoFactorEnabled {
        // Return partial response indicating 2FA required
        return &dto.AuthResponse{
            TokenType: "2FA_REQUIRED",
            User:      dto.ToUserDTO(user),
        }, nil
    }

    // Generate tokens
    return s.generateAuthResponse(ctx, user, userAgent, clientIP)
}

// SendVerificationOTP generates and sends verification code
func (s *authService) SendVerificationOTP(ctx context.Context, email string) error {
    user, err := s.repo.GetUserByEmail(ctx, email)
    if err != nil {
        return fmt.Errorf("user not found: %w", err)
    }

    if user.EmailVerified {
        return errors.New("email already verified")
    }

    // Generate OTP
    code := s.otpManager.GenerateOTP()
    
    otp := &models.OTP{
        ID:        uuid.New(),
        UserID:    user.ID,
        Code:      s.hashManager.HashOTP(code), // Hash OTP before storing
        Type:      "email_verification",
        ExpiresAt: time.Now().Add(s.config.Security.OTPExpiry),
        CreatedAt: time.Now(),
    }

    if err := s.repo.CreateOTP(ctx, otp); err != nil {
        return fmt.Errorf("failed to create OTP: %w", err)
    }

    // Send email
    if err := s.emailSender.SendVerificationEmail(user.Email, code); err != nil {
        return fmt.Errorf("failed to send email: %w", err)
    }

    return nil
}

// VerifyEmail handles email verification
func (s *authService) VerifyEmail(ctx context.Context, req *dto.VerifyOTPRequest) error {
    user, err := s.repo.GetUserByEmail(ctx, req.Email)
    if err != nil {
        return fmt.Errorf("user not found: %w", err)
    }

    // Hash the provided code for comparison
    hashedCode := s.hashManager.HashOTP(req.Code)
    
    otp, err := s.repo.GetOTP(ctx, user.ID, hashedCode, "email_verification")
    if err != nil {
        return errors.New("invalid or expired verification code")
    }

    // Mark OTP as verified
    if err := s.repo.VerifyOTP(ctx, otp.ID); err != nil {
        return fmt.Errorf("failed to verify OTP: %w", err)
    }

    // Update user
    user.EmailVerified = true
    if user.EmailVerified && user.PhoneVerified {
        user.Status = models.StatusActive
    }
    user.UpdatedAt = time.Now()

    return s.repo.UpdateUser(ctx, user)
}

// Generate2FASecret creates a new TOTP secret for the user
func (s *authService) Generate2FASecret(ctx context.Context, userID uuid.UUID) (*dto.TwoFactorResponse, error) {
    user, err := s.repo.GetUserByID(ctx, userID)
    if err != nil {
        return nil, fmt.Errorf("user not found: %w", err)
    }

    if user.TwoFactorEnabled {
        return nil, errors.New("2FA is already enabled")
    }

    // Generate TOTP secret
    key, err := totp.Generate(totp.GenerateOpts{
        Issuer:      s.config.JWT.Issuer,
        AccountName: user.Email,
        Period:      30,
        Digits:      6,
    })
    if err != nil {
        return nil, fmt.Errorf("failed to generate TOTP secret: %w", err)
    }

    // Store secret temporarily (not enabled until verified)
    user.TwoFactorSecret = key.Secret()
    if err := s.repo.UpdateUser(ctx, user); err != nil {
        return nil, fmt.Errorf("failed to update user: %w", err)
    }

    return &dto.TwoFactorResponse{
        Secret:    key.Secret(),
        QRCodeURL: key.URL(),
        Enabled:   false,
        Message:   "Scan the QR code with Google Authenticator or similar app",
    }, nil
}

// Enable2FA verifies and enables 2FA for the user
func (s *authService) Enable2FA(ctx context.Context, userID uuid.UUID, req *dto.Enable2FARequest) error {
    user, err := s.repo.GetUserByID(ctx, userID)
    if err != nil {
        return fmt.Errorf("user not found: %w", err)
    }

    if user.TwoFactorEnabled {
        return errors.New("2FA is already enabled")
    }

    if user.TwoFactorSecret == "" {
        return errors.New("2FA secret not generated")
    }

    // Verify TOTP code
    valid := totp.Validate(req.Code, user.TwoFactorSecret)
    if !valid {
        return errors.New("invalid verification code")
    }

    // Enable 2FA
    user.TwoFactorEnabled = true
    user.UpdatedAt = time.Now()

    return s.repo.UpdateUser(ctx, user)
}

// Validate2FA checks if the provided TOTP code is valid
func (s *authService) Validate2FA(ctx context.Context, userID uuid.UUID, code string) (bool, error) {
    user, err := s.repo.GetUserByID(ctx, userID)
    if err != nil {
        return false, fmt.Errorf("user not found: %w", err)
    }

    if !user.TwoFactorEnabled {
        return false, errors.New("2FA is not enabled")
    }

    return totp.Validate(code, user.TwoFactorSecret), nil
}

// GetSessions returns all active sessions for a user
func (s *authService) GetSessions(ctx context.Context, userID uuid.UUID, currentSessionID uuid.UUID) ([]dto.SessionResponse, error) {
    sessions, err := s.repo.GetUserSessions(ctx, userID)
    if err != nil {
        return nil, fmt.Errorf("failed to get sessions: %w", err)
    }

    var sessionDTOs []dto.SessionResponse
    for _, session := range sessions {
        sessionDTOs = append(sessionDTOs, dto.SessionResponse{
            ID:        session.ID,
            UserAgent: session.UserAgent,
            ClientIP:  session.ClientIP,
            CreatedAt: session.CreatedAt,
            ExpiresAt: session.ExpiresAt,
            IsCurrent: session.ID == currentSessionID,
        })
    }

    return sessionDTOs, nil
}

// RevokeAllSessions terminates all user sessions except the current one
func (s *authService) RevokeAllSessions(ctx context.Context, userID uuid.UUID, exceptSessionID uuid.UUID) error {
    sessions, err := s.repo.GetUserSessions(ctx, userID)
    if err != nil {
        return fmt.Errorf("failed to get sessions: %w", err)
    }

    for _, session := range sessions {
        if session.ID != exceptSessionID {
            if err := s.repo.DeleteSession(ctx, session.ID); err != nil {
                return fmt.Errorf("failed to delete session: %w", err)
            }
        }
    }

    return nil
}

// Helper: Generate authentication response
func (s *authService) generateAuthResponse(ctx context.Context, user *models.User, userAgent, clientIP string) (*dto.AuthResponse, error) {
    // Generate tokens
    accessToken, err := s.jwtManager.GenerateAccessToken(user.ID.String(), user.Email, string(user.Role))
    if err != nil {
        return nil, fmt.Errorf("failed to generate access token: %w", err)
    }

    refreshToken, err := s.jwtManager.GenerateRefreshToken(user.ID.String(), user.Email, string(user.Role))
    if err != nil {
        return nil, fmt.Errorf("failed to generate refresh token: %w", err)
    }

    // Create session if user agent is provided
    if userAgent != "" {
        session := &models.UserSession{
            ID:           uuid.New(),
            UserID:       user.ID,
            RefreshToken: refreshToken.Token,
            UserAgent:    userAgent,
            ClientIP:     clientIP,
            ExpiresAt:    refreshToken.ExpiresAt,
            CreatedAt:    time.Now(),
        }
        
        if err := s.repo.CreateSession(ctx, session); err != nil {
            return nil, fmt.Errorf("failed to create session: %w", err)
        }
    }

    return &dto.AuthResponse{
        AccessToken:  accessToken.Token,
        RefreshToken: refreshToken.Token,
        ExpiresAt:    accessToken.ExpiresAt,
        TokenType:    "Bearer",
        User:         dto.ToUserDTO(user),
    }, nil
}