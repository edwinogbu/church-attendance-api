package dto

import (
    "time"
    
    "github.com/go-playground/validator/v10"
    "github.com/google/uuid"
)

var validate = validator.New()

// Request DTOs
type RegisterRequest struct {
    Email       string `json:"email" validate:"required,email,max=255"`
    Password    string `json:"password" validate:"required,min=8,max=72,containsany=!@#$%^&*"`
    FirstName   string `json:"first_name" validate:"required,min=2,max=100"`
    LastName    string `json:"last_name" validate:"required,min=2,max=100"`
    PhoneNumber string `json:"phone_number" validate:"required,e164"`
}

func (r *RegisterRequest) Validate() error {
    return validate.Struct(r)
}

type LoginRequest struct {
    Email    string `json:"email" validate:"required,email"`
    Password string `json:"password" validate:"required"`
}

func (r *LoginRequest) Validate() error {
    return validate.Struct(r)
}

type VerifyOTPRequest struct {
    Email string `json:"email" validate:"required,email"`
    Code  string `json:"code" validate:"required,len=6,numeric"`
}

func (r *VerifyOTPRequest) Validate() error {
    return validate.Struct(r)
}

type RefreshTokenRequest struct {
    RefreshToken string `json:"refresh_token" validate:"required"`
}

func (r *RefreshTokenRequest) Validate() error {
    return validate.Struct(r)
}

type ForgotPasswordRequest struct {
    Email string `json:"email" validate:"required,email"`
}

func (r *ForgotPasswordRequest) Validate() error {
    return validate.Struct(r)
}

type ResetPasswordRequest struct {
    Email       string `json:"email" validate:"required,email"`
    Code        string `json:"code" validate:"required,len=6,numeric"`
    NewPassword string `json:"new_password" validate:"required,min=8,max=72,containsany=!@#$%^&*"`
}

func (r *ResetPasswordRequest) Validate() error {
    return validate.Struct(r)
}

type ChangePasswordRequest struct {
    CurrentPassword string `json:"current_password" validate:"required"`
    NewPassword     string `json:"new_password" validate:"required,min=8,max=72,containsany=!@#$%^&*"`
}

func (r *ChangePasswordRequest) Validate() error {
    return validate.Struct(r)
}

type Enable2FARequest struct {
    Code string `json:"code" validate:"required,len=6,numeric"`
}

func (r *Enable2FARequest) Validate() error {
    return validate.Struct(r)
}

// Response DTOs
type AuthResponse struct {
    AccessToken  string    `json:"access_token"`
    RefreshToken string    `json:"refresh_token"`
    ExpiresAt    time.Time `json:"expires_at"`
    TokenType    string    `json:"token_type"`
    User         UserDTO   `json:"user"`
}

type UserDTO struct {
    ID             uuid.UUID `json:"id"`
    Email          string    `json:"email"`
    FirstName      string    `json:"first_name"`
    LastName       string    `json:"last_name"`
    PhoneNumber    string    `json:"phone_number"`
    Role           string    `json:"role"`
    Status         string    `json:"status"`
    EmailVerified  bool      `json:"email_verified"`
    TwoFactorEnabled bool    `json:"two_factor_enabled"`
    ProfilePicture string    `json:"profile_picture"`
    CreatedAt      time.Time `json:"created_at"`
}

type MessageResponse struct {
    Message string `json:"message"`
    Status  string `json:"status"`
}

type TwoFactorResponse struct {
    Secret     string `json:"secret,omitempty"`
    QRCodeURL  string `json:"qr_code_url,omitempty"`
    Enabled    bool   `json:"enabled"`
    Message    string `json:"message"`
}

type SessionResponse struct {
    ID        uuid.UUID `json:"id"`
    UserAgent string    `json:"user_agent"`
    ClientIP  string    `json:"client_ip"`
    CreatedAt time.Time `json:"created_at"`
    ExpiresAt time.Time `json:"expires_at"`
    IsCurrent bool      `json:"is_current"`
}

// Conversion functions
func ToUserDTO(user *models.User) UserDTO {
    return UserDTO{
        ID:             user.ID,
        Email:          user.Email,
        FirstName:      user.FirstName,
        LastName:       user.LastName,
        PhoneNumber:    user.PhoneNumber,
        Role:           string(user.Role),
        Status:         string(user.Status),
        EmailVerified:  user.EmailVerified,
        TwoFactorEnabled: user.TwoFactorEnabled,
        ProfilePicture: user.ProfilePicture,
        CreatedAt:      user.CreatedAt,
    }
}