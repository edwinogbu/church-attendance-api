package utils

import (
    "encoding/json"
    "net/http"
    
    "github.com/go-playground/validator/v10"
)

type APIResponse struct {
    Success bool        `json:"success"`
    Message string      `json:"message"`
    Data    interface{} `json:"data,omitempty"`
    Errors  interface{} `json:"errors,omitempty"`
}

type ResponseHandler struct {
    validator *validator.Validate
}

func NewResponseHandler() *ResponseHandler {
    return &ResponseHandler{
        validator: validator.New(),
    }
}

func (h *ResponseHandler) Success(w http.ResponseWriter, status int, message string, data interface{}) {
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(status)
    
    response := APIResponse{
        Success: true,
        Message: message,
        Data:    data,
    }
    
    json.NewEncoder(w).Encode(response)
}

func (h *ResponseHandler) Error(w http.ResponseWriter, status int, message string) {
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(status)
    
    response := APIResponse{
        Success: false,
        Message: message,
    }
    
    json.NewEncoder(w).Encode(response)
}

func (h *ResponseHandler) ValidationError(w http.ResponseWriter, err error) {
    var errors []string
    
    if validationErrors, ok := err.(validator.ValidationErrors); ok {
        for _, e := range validationErrors {
            errors = append(errors, formatValidationError(e))
        }
    } else {
        errors = append(errors, err.Error())
    }
    
    w.Header().Set("Content-Type", "application/json")
    w.WriteHeader(http.StatusBadRequest)
    
    response := APIResponse{
        Success: false,
        Message: "Validation failed",
        Errors:  errors,
    }
    
    json.NewEncoder(w).Encode(response)
}

func formatValidationError(e validator.FieldError) string {
    switch e.Tag() {
    case "required":
        return e.Field() + " is required"
    case "email":
        return "Invalid email format"
    case "min":
        return e.Field() + " must be at least " + e.Param() + " characters"
    case "max":
        return e.Field() + " must be at most " + e.Param() + " characters"
    case "containsany":
        return e.Field() + " must contain at least one special character (!@#$%^&*)"
    case "e164":
        return "Invalid phone number format (use E.164 format: +1234567890)"
    case "len":
        return e.Field() + " must be exactly " + e.Param() + " characters"
    case "numeric":
        return e.Field() + " must contain only numbers"
    default:
        return e.Field() + " failed validation: " + e.Tag()
    }
}