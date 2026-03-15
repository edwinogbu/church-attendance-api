package models

import (
    "database/sql"
    "time"
    
    "github.com/google/uuid"
)

type UserRole string
type UserStatus string

const (
    RoleAdmin     UserRole = "admin"
    RolePastor    UserRole = "pastor"
    RoleSecretary UserRole = "secretary"
    RoleMember    UserRole = "member"
    
    StatusActive   UserStatus = "active"
    StatusInactive UserStatus = "inactive"
    StatusSuspended UserStatus = "suspended"
    StatusPending   UserStatus = "pending"
)

type User struct {
    ID             uuid.UUID    `db:"id" json:"id"`
    Email          string       `db:"email" json:"email"`
    PasswordHash   string       `db:"password_hash" json:"-"`
    FirstName      string       `db:"first_name" json:"first_name"`
    LastName       string       `db:"last_name" json:"last_name"`
    PhoneNumber    string       `db:"phone_number" json:"phone_number"`
    Role           UserRole     `db:"role" json:"role"`
    Status         UserStatus   `db:"status" json:"status"`
    EmailVerified  bool         `db:"email_verified" json:"email_verified"`
    PhoneVerified  bool         `db:"phone_verified" json:"phone_verified"`
    LastLoginAt    *time.Time   `db:"last_login_at" json:"last_login_at"`
    LoginAttempts  int          `db:"login_attempts" json:"-"`
    LockedUntil    *time.Time   `db:"locked_until" json:"-"`
    TwoFactorSecret string      `db:"two_factor_secret" json:"-"`
    TwoFactorEnabled bool       `db:"two_factor_enabled" json:"two_factor_enabled"`
    ProfilePicture string       `db:"profile_picture" json:"profile_picture"`
    CreatedAt      time.Time    `db:"created_at" json:"created_at"`
    UpdatedAt      time.Time    `db:"updated_at" json:"updated_at"`
    DeletedAt      sql.NullTime `db:"deleted_at" json:"-"`
}

type UserSession struct {
    ID           uuid.UUID `db:"id" json:"id"`
    UserID       uuid.UUID `db:"user_id" json:"user_id"`
    RefreshToken string    `db:"refresh_token" json:"-"`
    UserAgent    string    `db:"user_agent" json:"user_agent"`
    ClientIP     string    `db:"client_ip" json:"client_ip"`
    ExpiresAt    time.Time `db:"expires_at" json:"expires_at"`
    CreatedAt    time.Time `db:"created_at" json:"created_at"`
}

type OTP struct {
    ID        uuid.UUID `db:"id" json:"id"`
    UserID    uuid.UUID `db:"user_id" json:"user_id"`
    Code      string    `db:"code" json:"-"`
    Type      string    `db:"type" json:"type"`
    Attempts  int       `db:"attempts" json:"-"`
    ExpiresAt time.Time `db:"expires_at" json:"expires_at"`
    Verified  bool      `db:"verified" json:"verified"`
    CreatedAt time.Time `db:"created_at" json:"created_at"`
}

// Table names
func (User) TableName() string { return "users" }
func (UserSession) TableName() string { return "user_sessions" }
func (OTP) TableName() string { return "otps" }