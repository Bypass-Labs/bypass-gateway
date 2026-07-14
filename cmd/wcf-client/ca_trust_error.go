package main

import "errors"

const (
	caTrustApprovalCanceledCode = "ca_trust_approval_canceled"
	caTrustHelperTimeoutCode    = "ca_trust_helper_timeout"
	caTrustInstallFailedCode    = "ca_trust_install_failed"
	caTrustCleanupRequiredCode  = "ca_trust_cleanup_required"
)

type caTrustOperationError struct {
	Code string
	Err  error
}

func (e *caTrustOperationError) Error() string { return e.Err.Error() }
func (e *caTrustOperationError) Unwrap() error { return e.Err }

func caTrustOperationErrorCode(err error) string {
	var operationErr *caTrustOperationError
	if errors.As(err, &operationErr) {
		return operationErr.Code
	}
	return ""
}
