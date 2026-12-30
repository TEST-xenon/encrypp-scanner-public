// Package apperr provides a centralized, zero-dependency error registry for Encrypp.
//
// It separates safe user-facing messages from internal diagnostic details,
// organizes codes by functional domain, records severity and retryability, and
// preserves original error causes via Unwrap() for errors.Is / errors.As.
package apperr

import (
	"errors"
	"fmt"
	"maps"
)

// Severity describes the operational impact of an error.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityWarning  Severity = "warning"
	SeverityError    Severity = "error"
	SeverityCritical Severity = "critical"
)

// Code identifies a standardized error across Encrypp domains.
type Code string

const (
	CodeConfigMissing      Code = "CONFIG_MISSING"
	CodeConfigInvalid      Code = "CONFIG_INVALID"
	CodeValidationFailed   Code = "VALIDATION_FAILED"
	CodeNotFound           Code = "RESOURCE_NOT_FOUND"
	CodePermissionDenied   Code = "PERMISSION_DENIED"
	CodeScanIO             Code = "SCAN_IO_ERROR"
	CodeScanParse          Code = "SCAN_PARSE_ERROR"
	CodeScanTimeout        Code = "SCAN_TIMEOUT"
	CodeDataVerifyFailed   Code = "DATA_VERIFY_FAILED"
	CodeDataExpired        Code = "DATA_EXPIRED"
	CodeMCPInvalidInput    Code = "MCP_INVALID_INPUT"
	CodeMCPNotFound        Code = "MCP_NOT_FOUND"
	CodeMCPBusy            Code = "MCP_BUSY"
	CodeReleaseSignFailed  Code = "RELEASE_SIGN_FAILED"
	CodeReleaseBuildFailed Code = "RELEASE_BUILD_FAILED"
	CodeNetworkError       Code = "NETWORK_ERROR"
	CodeInternal           Code = "INTERNAL_ERROR"
)

// Definition holds the canonical metadata for an error Code.
type Definition struct {
	Code          Code
	Domain        string
	Severity      Severity
	Retryable     bool
	PublicMessage string
}

var registry = map[Code]Definition{
	CodeConfigMissing:      {CodeConfigMissing, "config", SeverityError, false, "Required configuration is missing."},
	CodeConfigInvalid:      {CodeConfigInvalid, "config", SeverityError, false, "Configuration is invalid."},
	CodeValidationFailed:   {CodeValidationFailed, "validation", SeverityWarning, false, "Input validation failed."},
	CodeNotFound:           {CodeNotFound, "resource", SeverityInfo, false, "The requested resource was not found."},
	CodePermissionDenied:   {CodePermissionDenied, "auth", SeverityWarning, false, "Permission denied."},
	CodeScanIO:             {CodeScanIO, "scanner", SeverityError, true, "Unable to read scan target."},
	CodeScanParse:          {CodeScanParse, "scanner", SeverityWarning, false, "Unable to parse source file."},
	CodeScanTimeout:        {CodeScanTimeout, "scanner", SeverityWarning, true, "The scan timed out."},
	CodeDataVerifyFailed:   {CodeDataVerifyFailed, "datasync", SeverityError, false, "Knowledge bundle verification failed."},
	CodeDataExpired:        {CodeDataExpired, "datasync", SeverityWarning, false, "Knowledge bundle has expired."},
	CodeMCPInvalidInput:    {CodeMCPInvalidInput, "mcp", SeverityWarning, false, "Invalid MCP request."},
	CodeMCPNotFound:        {CodeMCPNotFound, "mcp", SeverityInfo, false, "Requested scan or resource was not found."},
	CodeMCPBusy:            {CodeMCPBusy, "mcp", SeverityWarning, true, "The MCP server is busy. Please retry."},
	CodeReleaseSignFailed:  {CodeReleaseSignFailed, "release", SeverityCritical, false, "Release signing failed."},
	CodeReleaseBuildFailed: {CodeReleaseBuildFailed, "release", SeverityError, false, "Release build failed."},
	CodeNetworkError:       {CodeNetworkError, "network", SeverityWarning, true, "A network operation failed."},
	CodeInternal:           {CodeInternal, "internal", SeverityCritical, false, "An unexpected internal error occurred."},
}

// Lookup returns the canonical Definition for a Code, falling back to CodeInternal.
func Lookup(code Code) Definition {
	if def, ok := registry[code]; ok {
		return def
	}
	return registry[CodeInternal]
}

// AppError is a typed domain error that preserves the underlying cause.
type AppError struct {
	Code          Code
	Domain        string
	Severity      Severity
	Retryable     bool
	PublicMessage string
	InternalMsg   string
	Context       map[string]any
	Cause         error
}

// Error returns the internal diagnostic message for logs and Go error chains.
func (e *AppError) Error() string {
	if e == nil {
		return ""
	}
	if e.InternalMsg != "" {
		return fmt.Sprintf("%s: %s", e.Code, e.InternalMsg)
	}
	if e.Cause != nil {
		return fmt.Sprintf("%s: %s", e.Code, e.Cause.Error())
	}
	return fmt.Sprintf("%s: %s", e.Code, e.PublicMessage)
}

// Unwrap returns the original wrapped error so errors.Is and errors.As work.
func (e *AppError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Cause
}

// PublicError is the safe external payload with no internal details or causes.
type PublicError struct {
	Code      Code     `json:"code"`
	Domain    string   `json:"domain"`
	Message   string   `json:"message"`
	Severity  Severity `json:"severity"`
	Retryable bool     `json:"retryable"`
}

// PublicPayload returns the safe user-facing representation of the error.
func (e *AppError) PublicPayload() PublicError {
	if e == nil {
		def := Lookup(CodeInternal)
		return PublicError{Code: def.Code, Domain: def.Domain, Message: def.PublicMessage, Severity: def.Severity, Retryable: def.Retryable}
	}
	return PublicError{
		Code:      e.Code,
		Domain:    e.Domain,
		Message:   e.PublicMessage,
		Severity:  e.Severity,
		Retryable: e.Retryable,
	}
}

// New constructs a new AppError from the centralized registry.
func New(code Code, internalMsg string) *AppError {
	return Wrap(code, nil, internalMsg)
}

// Wrap attaches a Code and safe public defaults while preserving cause.
func Wrap(code Code, cause error, internalMsg string) *AppError {
	def := Lookup(code)
	return &AppError{
		Code:          def.Code,
		Domain:        def.Domain,
		Severity:      def.Severity,
		Retryable:     def.Retryable,
		PublicMessage: def.PublicMessage,
		InternalMsg:   internalMsg,
		Cause:         cause,
	}
}

// WithContext returns a shallow copy of the error with sanitized metadata added.
func (e *AppError) WithContext(kv map[string]any) *AppError {
	if e == nil {
		return nil
	}
	cp := *e
	cp.Context = make(map[string]any, len(e.Context)+len(kv))
	maps.Copy(cp.Context, e.Context)
	for k, v := range kv {
		if isSensitiveKey(k) {
			cp.Context[k] = "[REDACTED]"
		} else {
			cp.Context[k] = v
		}
	}
	return &cp
}

func isSensitiveKey(k string) bool {
	switch k {
	case "authorization", "Authorization", "token", "access_token", "api_key", "secret", "password", "private_key":
		return true
	default:
		return false
	}
}

// IsRetryable reports whether err represents a retryable failure.
func IsRetryable(err error) bool {
	var ae *AppError
	if errors.As(err, &ae) {
		return ae.Retryable
	}
	return false
}
