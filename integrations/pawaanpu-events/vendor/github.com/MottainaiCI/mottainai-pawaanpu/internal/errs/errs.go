/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

// Package errs creates the errors returned to the clients: gRPC statuses
// with an ErrorDetail.
package errs

import (
	"errors"
	"io/fs"
	"syscall"

	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// New creates an error with a reason.
func New(code codes.Code, reason commonpb.ErrorReason, format string, a ...interface{}) error {
	s := status.Newf(code, format, a...)
	if d, err := s.WithDetails(&commonpb.ErrorDetail{Reason: reason}); err == nil {
		s = d
	}
	return s.Err()
}

func Invalid(format string, a ...interface{}) error {
	return status.Errorf(codes.InvalidArgument, format, a...)
}

func Precondition(format string, a ...interface{}) error {
	return status.Errorf(codes.FailedPrecondition, format, a...)
}

// Identity is the error of a limit of limits.per_identity or of a policy.
func Identity(key string, max int) error {
	return Exhausted("limit of the identity reached: %s is %d", key, max)
}

func Exhausted(format string, a ...interface{}) error {
	return New(codes.ResourceExhausted, commonpb.ErrorReason_ERROR_REASON_LIMIT, format, a...)
}

// NotFound is returned also for the resources of the other clients, to not
// reveal that they exist.
func NotFound(kind, id string) error {
	return status.Errorf(codes.NotFound, "%s %s not found", kind, id)
}

// FromOS converts the errors of the filesystem operations.
func FromOS(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	code := codes.Internal
	switch {
	case errors.Is(err, fs.ErrNotExist):
		code = codes.NotFound
	case errors.Is(err, fs.ErrExist), errors.Is(err, syscall.ENOTEMPTY):
		code = codes.AlreadyExists
	case errors.Is(err, fs.ErrPermission):
		code = codes.PermissionDenied
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		code = codes.ResourceExhausted
	case errors.Is(err, syscall.ENOTDIR), errors.Is(err, syscall.EISDIR),
		errors.Is(err, syscall.EINVAL), errors.Is(err, syscall.ELOOP),
		errors.Is(err, syscall.ENAMETOOLONG):
		code = codes.InvalidArgument
	default:
		// os.Root doesn't export the error of the paths outside of the root.
		var pe *fs.PathError
		if errors.As(err, &pe) && pe.Err != nil && pe.Err.Error() == "path escapes from parent" {
			code = codes.PermissionDenied
		}
	}
	return status.Error(code, err.Error())
}
