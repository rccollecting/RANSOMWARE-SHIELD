package domain

import (
	"errors"
	"fmt"
)

// ErrorCode es el código estable de error de la API (contrato: ErrorBody.code).
type ErrorCode string

// Códigos del contrato (contracts/openapi/shield.v1.yaml).
const (
	CodeUnauthorized ErrorCode = "unauthorized"
	CodeForbidden    ErrorCode = "forbidden"
	CodeTOTPRequired ErrorCode = "totp_required"
	CodeTOTPInvalid  ErrorCode = "totp_invalid"
	CodeCSRF         ErrorCode = "csrf"
	CodeNotFound     ErrorCode = "not_found"
	CodeValidation   ErrorCode = "validation"
	CodeGuardrail    ErrorCode = "guardrail_violation"
	CodeLocked       ErrorCode = "locked"
	CodeRateLimited  ErrorCode = "rate_limited"
	CodeConflict     ErrorCode = "conflict"
	CodeE1NotAllowed ErrorCode = "e1_not_allowed"
	CodeInternal     ErrorCode = "internal"
	// CodeUnavailable no está en la lista del contrato: se usa con 503 cuando
	// la base no responde y el cliente debe reintentar. Ver reporte.
	CodeUnavailable ErrorCode = "internal"
)

// Error es un error con código de API y mensaje para el usuario (en español).
// Nunca debe llevar secretos.
type Error struct {
	Code    ErrorCode
	Message string
	Details any
}

func (e *Error) Error() string { return string(e.Code) + ": " + e.Message }

// Errf arma un *Error con mensaje formateado.
func Errf(code ErrorCode, format string, args ...any) *Error {
	return &Error{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Errores frecuentes.
var (
	ErrNotFound     = &Error{Code: CodeNotFound, Message: "no encontrado"}
	ErrForbidden    = &Error{Code: CodeForbidden, Message: "no tenés permiso para esta acción"}
	ErrUnauthorized = &Error{Code: CodeUnauthorized, Message: "no autenticado"}
	ErrConflict     = &Error{Code: CodeConflict, Message: "conflicto con el estado actual"}
	// ErrUnavailable indica una falla transitoria (base caída): el cliente reintenta.
	ErrUnavailable = errors.New("servicio no disponible temporalmente")
)

// AsError devuelve el *Error contenido en err, si hay.
func AsError(err error) (*Error, bool) {
	var e *Error
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

// IsNotFound informa si err es "no encontrado".
func IsNotFound(err error) bool {
	e, ok := AsError(err)
	return ok && e.Code == CodeNotFound
}
