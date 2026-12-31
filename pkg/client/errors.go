/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package pawaanpu

import (
	"context"
	"errors"

	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Error is an error returned by the runtime.
type Error struct {
	Code    codes.Code
	Reason  commonpb.ErrorReason
	Message string
	err     error
}

func (e *Error) Error() string { return e.Message }

func (e *Error) Unwrap() error { return e.err }

// Reason returns the reason of an error of the runtime.
func Reason(err error) commonpb.ErrorReason {
	s, _ := status.FromError(err)
	for _, d := range s.Details() {
		if e, ok := d.(*commonpb.ErrorDetail); ok {
			return e.Reason
		}
	}
	return commonpb.ErrorReason_ERROR_REASON_UNSPECIFIED
}

// wrapError converts the gRPC errors to Error.
func wrapError(err error) error {
	if err == nil {
		return nil
	}
	var e *Error
	if errors.As(err, &e) {
		return err
	}
	s, ok := status.FromError(err)
	if !ok {
		return err
	}
	return &Error{Code: s.Code(), Reason: Reason(err), Message: s.Message(), err: err}
}

func isCode(err error, c codes.Code) bool { return status.Code(err) == c }

// IsUnimplemented returns true if the runtime is too old for the operation.
func IsUnimplemented(err error) bool { return isCode(err, codes.Unimplemented) }

// IsNotFound returns true if the resource doesn't exist or it belongs to
// another client.
func IsNotFound(err error) bool { return isCode(err, codes.NotFound) }

// IsAlreadyExists returns true if the destination exists.
func IsAlreadyExists(err error) bool { return isCode(err, codes.AlreadyExists) }

// IsExhausted returns true for the errors of quota and limits.
func IsExhausted(err error) bool { return isCode(err, codes.ResourceExhausted) }

// IsDeadline returns true if the deadline of the request is expired. The runtime
// could notice it before the context of the client.
func IsDeadline(err error) bool {
	return errors.Is(err, context.DeadlineExceeded) || isCode(err, codes.DeadlineExceeded)
}

// IsUnauthenticated returns true if the credentials are refused.
func IsUnauthenticated(err error) bool { return isCode(err, codes.Unauthenticated) }
