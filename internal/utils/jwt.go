package utils

import (
    "crypto/rand"
    "encoding/base64"
    "errors"
    "fmt"
    "time"

    "github.com/golang-jwt/jwt/v5"
    "github.com/google/uuid"
    "your-project/config"
)

type TokenType string

const (
    AccessToken  TokenType = "access"
    RefreshToken TokenType = "refresh"
)

type Claims struct {
    UserID    string    `json:"user_id"`
    Email     string    `json:"email"`
    Role      string    `json:"role"`
    TokenType TokenType `json:"token_type"`
    jwt.RegisteredClaims
}

type TokenDetails struct {
    Token     string
    TokenID   string
    ExpiresAt time.Time
}

type JWTManager struct {
    config *config.JWTConfig
}

func NewJWTManager(cfg *config.JWTConfig) *JWTManager {
    return &JWTManager{
        config: cfg,
    }
}

// GenerateAccessToken creates a new access token
func (m *JWTManager) GenerateAccessToken(userID, email, role string) (*TokenDetails, error) {
    return m.generateToken(userID, email, role, AccessToken, m.config.AccessExpiry, m.config.Secret)
}

// GenerateRefreshToken creates a new refresh token
func (m *JWTManager) GenerateRefreshToken(userID, email, role string) (*TokenDetails, error) {
    return m.generateToken(userID, email, role, RefreshToken, m.config.RefreshExpiry, m.config.RefreshSecret)
}

func (m *JWTManager) generateToken(userID, email, role string, tokenType TokenType, expiry time.Duration, secret []byte) (*TokenDetails, error) {
    tokenID := uuid.New().String()
    
    now := time.Now()
    claims := Claims{
        UserID:    userID,
        Email:     email,
        Role:      role,
        TokenType: tokenType,
        RegisteredClaims: jwt.RegisteredClaims{
            ID:        tokenID,
            Subject:   userID,
            Issuer:    m.config.Issuer,
            IssuedAt:  jwt.NewNumericDate(now),
            NotBefore: jwt.NewNumericDate(now),
            ExpiresAt: jwt.NewNumericDate(now.Add(expiry)),
        },
    }

    token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
    signedToken, err := token.SignedString(secret)
    if err != nil {
        return nil, fmt.Errorf("failed to sign token: %w", err)
    }

    return &TokenDetails{
        Token:     signedToken,
        TokenID:   tokenID,
        ExpiresAt: now.Add(expiry),
    }, nil
}

// ValidateAccessToken validates and parses an access token
func (m *JWTManager) ValidateAccessToken(tokenString string) (*Claims, error) {
    return m.validateToken(tokenString, AccessToken, m.config.Secret)
}

// ValidateRefreshToken validates and parses a refresh token
func (m *JWTManager) ValidateRefreshToken(tokenString string) (*Claims, error) {
    return m.validateToken(tokenString, RefreshToken, m.config.RefreshSecret)
}

func (m *JWTManager) validateToken(tokenString string, expectedType TokenType, secret []byte) (*Claims, error) {
    token, err := jwt.ParseWithClaims(tokenString, &Claims{}, func(token *jwt.Token) (interface{}, error) {
        if _, ok := token.Method.(*jwt.SigningMethodHMAC); !ok {
            return nil, fmt.Errorf("unexpected signing method: %v", token.Header["alg"])
        }
        return secret, nil
    })

    if err != nil {
        return nil, fmt.Errorf("failed to parse token: %w", err)
    }

    claims, ok := token.Claims.(*Claims)
    if !ok || !token.Valid {
        return nil, errors.New("invalid token")
    }

    // Validate token type
    if claims.TokenType != expectedType {
        return nil, errors.New("invalid token type")
    }

    // Validate issuer
    if claims.Issuer != m.config.Issuer {
        return nil, errors.New("invalid token issuer")
    }

    return claims, nil
}

// RefreshTokens generates new access and refresh tokens
func (m *JWTManager) RefreshTokens(refreshToken string) (accessToken *TokenDetails, newRefreshToken *TokenDetails, err error) {
    // Validate refresh token
    claims, err := m.ValidateRefreshToken(refreshToken)
    if err != nil {
        return nil, nil, fmt.Errorf("invalid refresh token: %w", err)
    }

    // Check if refresh token is about to expire (within 24 hours)
    if time.Until(claims.ExpiresAt.Time) < 24*time.Hour {
        // Generate completely new refresh token
        newRefreshToken, err = m.GenerateRefreshToken(claims.UserID, claims.Email, claims.Role)
        if err != nil {
            return nil, nil, fmt.Errorf("failed to generate refresh token: %w", err)
        }
    } else {
        // Keep existing refresh token but generate a new one
        newRefreshToken = &TokenDetails{
            Token:     refreshToken,
            TokenID:   claims.ID,
            ExpiresAt: claims.ExpiresAt.Time,
        }
    }

    // Generate new access token
    accessToken, err = m.GenerateAccessToken(claims.UserID, claims.Email, claims.Role)
    if err != nil {
        return nil, nil, fmt.Errorf("failed to generate access token: %w", err)
    }

    return accessToken, newRefreshToken, nil
}

// GenerateCSRFToken creates a secure random token for CSRF protection
func GenerateCSRFToken() (string, error) {
    bytes := make([]byte, 32)
    if _, err := rand.Read(bytes); err != nil {
        return "", err
    }
    return base64.URLEncoding.EncodeToString(bytes), nil
}