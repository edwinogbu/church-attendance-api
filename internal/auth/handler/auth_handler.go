package handler

import (
    "encoding/json"
    "net/http"
    "strings"

    "github.com/google/uuid"
    "your-project/internal/auth/dto"
    "your-project/internal/auth/service"
    "your-project/internal/middleware"
    "your-project/internal/utils"
)

type AuthHandler struct {
    authService service.AuthService
    response    *utils.ResponseHandler
}

func NewAuthHandler(authService service.AuthService) *AuthHandler {
    return &AuthHandler{
        authService: authService,
        response:    utils.NewResponseHandler(),
    }
}

// Register handles user registration
// @Summary Register a new user
// @Description Register a new user with email and password
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.RegisterRequest true "Registration details"
// @Success 201 {object} utils.APIResponse{data=dto.AuthResponse}
// @Failure 400 {object} utils.APIResponse
// @Failure 409 {object} utils.APIResponse
// @Failure 500 {object} utils.APIResponse
// @Router /api/v1/auth/register [post]
func (h *AuthHandler) Register(w http.ResponseWriter, r *http.Request) {
    var req dto.RegisterRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    resp, err := h.authService.Register(r.Context(), &req)
    if err != nil {
        switch {
        case strings.Contains(err.Error(), "email already registered"):
            h.response.Error(w, http.StatusConflict, "Email already registered")
        default:
            h.response.Error(w, http.StatusInternalServerError, "Failed to register user")
        }
        return
    }

    h.response.Success(w, http.StatusCreated, "User registered successfully", resp)
}

// Login handles user authentication
// @Summary Login user
// @Description Authenticate user and return JWT tokens
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.LoginRequest true "Login credentials"
// @Success 200 {object} utils.APIResponse{data=dto.AuthResponse}
// @Failure 400 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Failure 403 {object} utils.APIResponse
// @Router /api/v1/auth/login [post]
func (h *AuthHandler) Login(w http.ResponseWriter, r *http.Request) {
    var req dto.LoginRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    userAgent := r.Header.Get("User-Agent")
    clientIP := getClientIP(r)

    resp, err := h.authService.Login(r.Context(), &req, userAgent, clientIP)
    if err != nil {
        switch {
        case strings.Contains(err.Error(), "invalid credentials"):
            h.response.Error(w, http.StatusUnauthorized, "Invalid email or password")
        case strings.Contains(err.Error(), "account is locked"):
            h.response.Error(w, http.StatusForbidden, err.Error())
        default:
            h.response.Error(w, http.StatusInternalServerError, "Login failed")
        }
        return
    }

    // Check if 2FA is required
    if resp.TokenType == "2FA_REQUIRED" {
        h.response.Success(w, http.StatusOK, "2FA verification required", resp)
        return
    }

    // Set secure cookies
    setTokenCookies(w, resp)

    h.response.Success(w, http.StatusOK, "Login successful", resp)
}

// RefreshToken handles token refresh
// @Summary Refresh access token
// @Description Get new access token using refresh token
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.RefreshTokenRequest true "Refresh token"
// @Success 200 {object} utils.APIResponse{data=dto.AuthResponse}
// @Failure 400 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/refresh [post]
func (h *AuthHandler) RefreshToken(w http.ResponseWriter, r *http.Request) {
    // Try to get refresh token from cookie first, then from request body
    refreshToken := getRefreshTokenFromCookie(r)
    
    if refreshToken == "" {
        var req dto.RefreshTokenRequest
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
            h.response.Error(w, http.StatusBadRequest, "Invalid request body")
            return
        }
        refreshToken = req.RefreshToken
    }

    if refreshToken == "" {
        h.response.Error(w, http.StatusBadRequest, "Refresh token is required")
        return
    }

    resp, err := h.authService.RefreshToken(r.Context(), &dto.RefreshTokenRequest{
        RefreshToken: refreshToken,
    })
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Invalid refresh token")
        return
    }

    // Update cookies
    setTokenCookies(w, resp)

    h.response.Success(w, http.StatusOK, "Token refreshed successfully", resp)
}

// Logout handles user logout
// @Summary Logout user
// @Description Invalidate user session and tokens
// @Tags Auth
// @Produce json
// @Security BearerAuth
// @Success 200 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/logout [post]
func (h *AuthHandler) Logout(w http.ResponseWriter, r *http.Request) {
    userID, err := getUserIDFromContext(r)
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Unauthorized")
        return
    }

    sessionID, _ := getSessionIDFromContext(r)

    if err := h.authService.Logout(r.Context(), userID, sessionID); err != nil {
        h.response.Error(w, http.StatusInternalServerError, "Logout failed")
        return
    }

    // Clear cookies
    clearTokenCookies(w)

    h.response.Success(w, http.StatusOK, "Logout successful", nil)
}

// SendVerificationOTP handles sending email verification code
// @Summary Send verification email
// @Description Send OTP code to user's email for verification
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.ForgotPasswordRequest true "Email address"
// @Success 200 {object} utils.APIResponse
// @Failure 400 {object} utils.APIResponse
// @Failure 404 {object} utils.APIResponse
// @Router /api/v1/auth/verify/send [post]
func (h *AuthHandler) SendVerificationOTP(w http.ResponseWriter, r *http.Request) {
    var req dto.ForgotPasswordRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    if err := h.authService.SendVerificationOTP(r.Context(), req.Email); err != nil {
        switch {
        case strings.Contains(err.Error(), "user not found"):
            h.response.Error(w, http.StatusNotFound, "User not found")
        case strings.Contains(err.Error(), "already verified"):
            h.response.Error(w, http.StatusBadRequest, "Email already verified")
        default:
            h.response.Error(w, http.StatusInternalServerError, "Failed to send verification code")
        }
        return
    }

    h.response.Success(w, http.StatusOK, "Verification code sent successfully", nil)
}

// VerifyEmail handles email verification
// @Summary Verify email
// @Description Verify user's email with OTP code
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.VerifyOTPRequest true "Verification details"
// @Success 200 {object} utils.APIResponse
// @Failure 400 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/verify/email [post]
func (h *AuthHandler) VerifyEmail(w http.ResponseWriter, r *http.Request) {
    var req dto.VerifyOTPRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    if err := h.authService.VerifyEmail(r.Context(), &req); err != nil {
        switch {
        case strings.Contains(err.Error(), "invalid or expired"):
            h.response.Error(w, http.StatusUnauthorized, "Invalid or expired verification code")
        default:
            h.response.Error(w, http.StatusInternalServerError, "Email verification failed")
        }
        return
    }

    h.response.Success(w, http.StatusOK, "Email verified successfully", nil)
}

// ForgotPassword handles password reset request
// @Summary Forgot password
// @Description Send password reset OTP to email
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.ForgotPasswordRequest true "Email address"
// @Success 200 {object} utils.APIResponse
// @Failure 400 {object} utils.APIResponse
// @Failure 404 {object} utils.APIResponse
// @Router /api/v1/auth/password/forgot [post]
func (h *AuthHandler) ForgotPassword(w http.ResponseWriter, r *http.Request) {
    var req dto.ForgotPasswordRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    if err := h.authService.ForgotPassword(r.Context(), &req); err != nil {
        if strings.Contains(err.Error(), "user not found") {
            // Return success even if user not found (security)
            h.response.Success(w, http.StatusOK, "If the email exists, a reset code will be sent", nil)
            return
        }
        h.response.Error(w, http.StatusInternalServerError, "Failed to process request")
        return
    }

    h.response.Success(w, http.StatusOK, "If the email exists, a reset code will be sent", nil)
}

// ResetPassword handles password reset
// @Summary Reset password
// @Description Reset password using OTP code
// @Tags Auth
// @Accept json
// @Produce json
// @Param request body dto.ResetPasswordRequest true "Reset password details"
// @Success 200 {object} utils.APIResponse
// @Failure 400 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/password/reset [post]
func (h *AuthHandler) ResetPassword(w http.ResponseWriter, r *http.Request) {
    var req dto.ResetPasswordRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    if err := h.authService.ResetPassword(r.Context(), &req); err != nil {
        switch {
        case strings.Contains(err.Error(), "invalid or expired"):
            h.response.Error(w, http.StatusUnauthorized, "Invalid or expired reset code")
        default:
            h.response.Error(w, http.StatusInternalServerError, "Password reset failed")
        }
        return
    }

    h.response.Success(w, http.StatusOK, "Password reset successful", nil)
}

// ChangePassword handles password change for authenticated users
// @Summary Change password
// @Description Change password for authenticated user
// @Tags Auth
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body dto.ChangePasswordRequest true "Change password details"
// @Success 200 {object} utils.APIResponse
// @Failure 400 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/password/change [post]
func (h *AuthHandler) ChangePassword(w http.ResponseWriter, r *http.Request) {
    userID, err := getUserIDFromContext(r)
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Unauthorized")
        return
    }

    var req dto.ChangePasswordRequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    if err := h.authService.ChangePassword(r.Context(), userID, &req); err != nil {
        switch {
        case strings.Contains(err.Error(), "invalid current password"):
            h.response.Error(w, http.StatusUnauthorized, "Current password is incorrect")
        default:
            h.response.Error(w, http.StatusInternalServerError, "Password change failed")
        }
        return
    }

    h.response.Success(w, http.StatusOK, "Password changed successfully", nil)
}

// Generate2FA handles 2FA secret generation
// @Summary Generate 2FA secret
// @Description Generate TOTP secret for 2FA
// @Tags Auth
// @Produce json
// @Security BearerAuth
// @Success 200 {object} utils.APIResponse{data=dto.TwoFactorResponse}
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/2fa/generate [post]
func (h *AuthHandler) Generate2FA(w http.ResponseWriter, r *http.Request) {
    userID, err := getUserIDFromContext(r)
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Unauthorized")
        return
    }

    resp, err := h.authService.Generate2FASecret(r.Context(), userID)
    if err != nil {
        h.response.Error(w, http.StatusInternalServerError, "Failed to generate 2FA secret")
        return
    }

    h.response.Success(w, http.StatusOK, "2FA secret generated", resp)
}

// Enable2FA handles enabling 2FA
// @Summary Enable 2FA
// @Description Enable two-factor authentication for user
// @Tags Auth
// @Accept json
// @Produce json
// @Security BearerAuth
// @Param request body dto.Enable2FARequest true "2FA verification code"
// @Success 200 {object} utils.APIResponse
// @Failure 400 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/2fa/enable [post]
func (h *AuthHandler) Enable2FA(w http.ResponseWriter, r *http.Request) {
    userID, err := getUserIDFromContext(r)
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Unauthorized")
        return
    }

    var req dto.Enable2FARequest
    if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid request body")
        return
    }

    if err := req.Validate(); err != nil {
        h.response.ValidationError(w, err)
        return
    }

    if err := h.authService.Enable2FA(r.Context(), userID, &req); err != nil {
        switch {
        case strings.Contains(err.Error(), "invalid verification code"):
            h.response.Error(w, http.StatusUnauthorized, "Invalid verification code")
        default:
            h.response.Error(w, http.StatusInternalServerError, "Failed to enable 2FA")
        }
        return
    }

    h.response.Success(w, http.StatusOK, "2FA enabled successfully", nil)
}

// GetSessions returns all active sessions
// @Summary Get active sessions
// @Description Get all active sessions for the authenticated user
// @Tags Auth
// @Produce json
// @Security BearerAuth
// @Success 200 {object} utils.APIResponse{data=[]dto.SessionResponse}
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/sessions [get]
func (h *AuthHandler) GetSessions(w http.ResponseWriter, r *http.Request) {
    userID, err := getUserIDFromContext(r)
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Unauthorized")
        return
    }

    sessionID, _ := getSessionIDFromContext(r)

    sessions, err := h.authService.GetSessions(r.Context(), userID, sessionID)
    if err != nil {
        h.response.Error(w, http.StatusInternalServerError, "Failed to get sessions")
        return
    }

    h.response.Success(w, http.StatusOK, "Sessions retrieved", sessions)
}

// RevokeSession handles session termination
// @Summary Revoke session
// @Description Revoke a specific session
// @Tags Auth
// @Produce json
// @Security BearerAuth
// @Param sessionId path string true "Session ID"
// @Success 200 {object} utils.APIResponse
// @Failure 400 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/sessions/{sessionId} [delete]
func (h *AuthHandler) RevokeSession(w http.ResponseWriter, r *http.Request) {
    userID, err := getUserIDFromContext(r)
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Unauthorized")
        return
    }

    sessionIDStr := r.URL.Path[len("/api/v1/auth/sessions/"):]
    sessionID, err := uuid.Parse(sessionIDStr)
    if err != nil {
        h.response.Error(w, http.StatusBadRequest, "Invalid session ID")
        return
    }

    if err := h.authService.RevokeSession(r.Context(), userID, sessionID); err != nil {
        h.response.Error(w, http.StatusInternalServerError, "Failed to revoke session")
        return
    }

    h.response.Success(w, http.StatusOK, "Session revoked successfully", nil)
}

// RevokeAllSessions handles terminating all sessions except current
// @Summary Revoke all sessions
// @Description Revoke all sessions except the current one
// @Tags Auth
// @Produce json
// @Security BearerAuth
// @Success 200 {object} utils.APIResponse
// @Failure 401 {object} utils.APIResponse
// @Router /api/v1/auth/sessions [delete]
func (h *AuthHandler) RevokeAllSessions(w http.ResponseWriter, r *http.Request) {
    userID, err := getUserIDFromContext(r)
    if err != nil {
        h.response.Error(w, http.StatusUnauthorized, "Unauthorized")
        return
    }

    sessionID, _ := getSessionIDFromContext(r)

    if err := h.authService.RevokeAllSessions(r.Context(), userID, sessionID); err != nil {
        h.response.Error(w, http.StatusInternalServerError, "Failed to revoke sessions")
        return
    }

    h.response.Success(w, http.StatusOK, "All other sessions revoked successfully", nil)
}

// Helper functions
func getClientIP(r *http.Request) string {
    if forwarded := r.Header.Get("X-Forwarded-For"); forwarded != "" {
		return strings.Split(forwarded, ",")[0]
	}
	if realIP := r.Header.Get("X-Real-IP"); realIP != "" {
		return realIP
	}
	ip := r.RemoteAddr
	if strings.Contains(ip, ":") {
		return strings.Split(ip, ":")[0]
	}
	return ip
}

func setTokenCookies(w http.ResponseWriter, resp *dto.AuthResponse) {
    // Access token cookie (httpOnly, secure)
    http.SetCookie(w, &http.Cookie{
        Name:     "access_token",
        Value:    resp.AccessToken,
        Path:     "/",
        HttpOnly: true,
        Secure:   true,
        SameSite: http.SameSiteStrictMode,
        Expires:  resp.ExpiresAt,
    })

    // Refresh token cookie (httpOnly, secure)
    http.SetCookie(w, &http.Cookie{
        Name:     "refresh_token",
        Value:    resp.RefreshToken,
        Path:     "/api/v1/auth/refresh",
        HttpOnly: true,
        Secure:   true,
        SameSite: http.SameSiteStrictMode,
        Expires:  time.Now().Add(7 * 24 * time.Hour),
    })
}

func clearTokenCookies(w http.ResponseWriter) {
    http.SetCookie(w, &http.Cookie{
        Name:     "access_token",
        Value:    "",
        Path:     "/",
        HttpOnly: true,
        Secure:   true,
        MaxAge:   -1,
    })
    
    http.SetCookie(w, &http.Cookie{
        Name:     "refresh_token",
        Value:    "",
        Path:     "/api/v1/auth/refresh",
        HttpOnly: true,
        Secure:   true,
        MaxAge:   -1,
    })
}

func getRefreshTokenFromCookie(r *http.Request) string {
    cookie, err := r.Cookie("refresh_token")
    if err != nil {
        return ""
    }
    return cookie.Value
}

func getUserIDFromContext(r *http.Request) (uuid.UUID, error) {
    userIDStr := r.Context().Value("user_id")
    if userIDStr == nil {
        return uuid.Nil, errors.New("user not found in context")
    }
    return uuid.Parse(userIDStr.(string))
}

func getSessionIDFromContext(r *http.Request) (uuid.UUID, error) {
    sessionIDStr := r.Context().Value("session_id")
    if sessionIDStr == nil {
        return uuid.Nil, errors.New("session not found in context")
    }
    return uuid.Parse(sessionIDStr.(string))
}