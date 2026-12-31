/*
Copyright © 2026 Mottainai
See AUTHORS and LICENSE for the license details and contributors.
*/

package server

import (
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/errs"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/permission"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/profiles"
	"github.com/MottainaiCI/mottainai-pawaanpu/internal/security"
	commonpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/common"
	controlpb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/control"
	datapb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/data"
	eventspb "github.com/MottainaiCI/mottainai-pawaanpu/pkg/protocol/v1/events"

	"google.golang.org/grpc/codes"
)

// none is for the operations available to every client: they manage its own
// session and its own transfers.
const none permission.Permission = ""

// permissions contains the permission required by every method. A method not
// present here is always refused.
var permissions = map[string]permission.Permission{
	controlpb.RuntimeService_Health_FullMethodName:          none,
	controlpb.RuntimeService_GetVersion_FullMethodName:      none,
	controlpb.RuntimeService_GetCapabilities_FullMethodName: none,
	controlpb.RuntimeService_GetInfo_FullMethodName:         permission.RuntimeRead,
	controlpb.RuntimeService_GetSystemInfo_FullMethodName:   permission.RuntimeRead,
	controlpb.RuntimeService_GetMetrics_FullMethodName:      permission.RuntimeRead,
	// The signature of the CA authorizes it.
	controlpb.RuntimeService_UpdateRevocationList_FullMethodName: none,
	controlpb.RuntimeService_UpdateCertificate_FullMethodName:    none,

	controlpb.SessionService_OpenSession_FullMethodName:  none,
	controlpb.SessionService_GetSession_FullMethodName:   none,
	controlpb.SessionService_RenewSession_FullMethodName: none,
	controlpb.SessionService_CloseSession_FullMethodName: none,
	controlpb.SessionService_ListSessions_FullMethodName: permission.SessionList,

	controlpb.WorkspaceService_CreateWorkspace_FullMethodName:   permission.WorkspaceCreate,
	controlpb.WorkspaceService_GetWorkspace_FullMethodName:      permission.WorkspaceRead,
	controlpb.WorkspaceService_ListWorkspaces_FullMethodName:    permission.WorkspaceRead,
	controlpb.WorkspaceService_GetWorkspaceUsage_FullMethodName: permission.WorkspaceRead,
	controlpb.WorkspaceService_UpdateWorkspace_FullMethodName:   permission.WorkspaceUpdate,
	controlpb.WorkspaceService_DestroyWorkspace_FullMethodName:  permission.WorkspaceDestroy,

	controlpb.ExecutionService_Start_FullMethodName:                permission.ExecutionStart,
	controlpb.ExecutionService_Status_FullMethodName:               permission.ExecutionRead,
	controlpb.ExecutionService_List_FullMethodName:                 permission.ExecutionRead,
	controlpb.ExecutionService_Wait_FullMethodName:                 permission.ExecutionRead,
	controlpb.ExecutionService_GetExecutionMetadata_FullMethodName: permission.ExecutionRead,
	controlpb.ExecutionService_Cancel_FullMethodName:               permission.ExecutionCancel,
	controlpb.ExecutionService_Signal_FullMethodName:               permission.ExecutionSignal,

	controlpb.FilesystemControlService_Stat_FullMethodName:            permission.FilesystemRead,
	controlpb.FilesystemControlService_ListDirectory_FullMethodName:   permission.FilesystemRead,
	controlpb.FilesystemControlService_Checksum_FullMethodName:        permission.FilesystemRead,
	controlpb.FilesystemControlService_ReadLink_FullMethodName:        permission.FilesystemRead,
	controlpb.FilesystemControlService_Search_FullMethodName:          permission.FilesystemRead,
	controlpb.FilesystemControlService_CreateDirectory_FullMethodName: permission.FilesystemWrite,
	controlpb.FilesystemControlService_Remove_FullMethodName:          permission.FilesystemWrite,
	controlpb.FilesystemControlService_Rename_FullMethodName:          permission.FilesystemWrite,
	controlpb.FilesystemControlService_Chmod_FullMethodName:           permission.FilesystemWrite,
	controlpb.FilesystemControlService_Chown_FullMethodName:           permission.FilesystemWrite,

	controlpb.SecretService_InjectSecret_FullMethodName:         permission.SecretsInject,
	controlpb.SecretService_AttachSecret_FullMethodName:         permission.SecretsAttach,
	controlpb.SecretService_DetachSecret_FullMethodName:         permission.SecretsAttach,
	controlpb.SecretService_RevokeSecret_FullMethodName:         permission.SecretsRevoke,
	controlpb.SecretService_ListSecretReferences_FullMethodName: permission.SecretsRead,
	controlpb.SecretService_GetSecretStatus_FullMethodName:      permission.SecretsRead,

	controlpb.IsolationService_ListProfiles_FullMethodName:   permission.IsolationRead,
	controlpb.IsolationService_GetProfile_FullMethodName:     permission.IsolationRead,
	controlpb.IsolationService_CreateProfile_FullMethodName:  permission.IsolationWrite,
	controlpb.IsolationService_UpdateProfile_FullMethodName:  permission.IsolationWrite,
	controlpb.IsolationService_RemoveProfile_FullMethodName:  permission.IsolationWrite,
	controlpb.IsolationService_ReloadProfiles_FullMethodName: permission.IsolationWrite,
	controlpb.IsolationService_DrainProfile_FullMethodName:   permission.IsolationDrain,
	controlpb.IsolationService_UndrainProfile_FullMethodName: permission.IsolationDrain,
	// It depends on the changes: see permittedRequest.
	controlpb.IsolationService_PrepareRootfs_FullMethodName:  none,
	controlpb.IsolationService_RollbackRootfs_FullMethodName: none,

	// The preparation of a transfer depends on its kind: see requestPermissions.
	controlpb.TransferControlService_PrepareUpload_FullMethodName:     none,
	controlpb.TransferControlService_PrepareFetch_FullMethodName:      none,
	controlpb.TransferControlService_GetTransferStatus_FullMethodName: none,
	controlpb.TransferControlService_ListTransfers_FullMethodName:     none,
	controlpb.TransferControlService_CancelTransfer_FullMethodName:    none,

	datapb.ArchiveTransferService_UploadArchive_FullMethodName: permission.ArchiveUpload,
	datapb.ArchiveTransferService_FetchArchive_FullMethodName:  permission.ArchiveFetch,
	datapb.FileTransferService_UploadFile_FullMethodName:       permission.FilesystemWrite,
	datapb.FileTransferService_FetchFile_FullMethodName:        permission.FilesystemRead,

	// Already authorized by PrepareRootfs.
	datapb.RootfsTransferService_UploadRootfs_FullMethodName: none,

	eventspb.EventService_SubscribeEvents_FullMethodName:   permission.EventsSubscribe,
	eventspb.EventService_ReplayEvents_FullMethodName:      permission.EventsSubscribe,
	eventspb.EventService_WatchExecution_FullMethodName:    permission.ExecutionRead,
	eventspb.EventService_WatchWorkspace_FullMethodName:    permission.WorkspaceRead,
	eventspb.EventService_WatchTransfer_FullMethodName:     none,
	eventspb.EventService_WatchRuntime_FullMethodName:      permission.RuntimeRead,
	eventspb.LogService_StreamExecutionLogs_FullMethodName: permission.ExecutionLogs,
	eventspb.LogService_GetExecutionLogs_FullMethodName:    permission.ExecutionLogs,
	eventspb.LogService_StreamRuntimeLogs_FullMethodName:   permission.RuntimeLogs,
	eventspb.TerminalService_AttachTerminal_FullMethodName: permission.ExecutionAttach,
	eventspb.TerminalService_AttachProcess_FullMethodName:  permission.ExecutionAttach,
}

// requestPermission returns the permission that depends on the content of
// the request.
func requestPermission(req interface{}) permission.Permission {
	const archive = controlpb.TransferKind_TRANSFER_KIND_ARCHIVE
	switch r := req.(type) {
	case *controlpb.PrepareUploadRequest:
		if r.Kind == archive {
			return permission.ArchiveUpload
		}
		return permission.FilesystemWrite
	case *controlpb.PrepareFetchRequest:
		if r.Kind == archive {
			return permission.ArchiveFetch
		}
		return permission.FilesystemRead
	case *controlpb.StartRequest:
		if len(r.Secrets) > 0 {
			return permission.SecretsAttach
		}
	}
	return none
}

func denied(p permission.Permission) error {
	return errs.New(codes.PermissionDenied, commonpb.ErrorReason_ERROR_REASON_POLICY,
		"operation not permitted by the policy of the client: %s", p)
}

// permitted verifies the policy of the listener that received the request.
func permitted(id *security.Identity, method string) error {
	p, ok := permissions[method]
	if !ok {
		return denied("unknown method")
	}
	if p != none && !id.Permissions.Has(p) {
		return denied(p)
	}
	return nil
}

// permittedRootfs verifies the upload of a rootfs. Who can modify the profiles
// can also replace their rootfs.
func permittedRootfs(id *security.Identity, r *controlpb.PrepareRootfsRequest) error {
	if id.Permissions.Has(permission.IsolationWrite) {
		return nil
	}
	if u := r.GetUpdate(); u == nil || profiles.HasChange(u.Change) || u.Revisions != nil {
		return denied(permission.IsolationWrite)
	}
	if !id.Permissions.Has(permission.IsolationRootfs) {
		return denied(permission.IsolationRootfs)
	}
	return nil
}

func permittedRequest(id *security.Identity, req interface{}) error {
	var clean *controlpb.CleanOptions
	switch r := req.(type) {
	case *controlpb.PrepareRootfsRequest:
		if err := permittedRootfs(id, r); err != nil {
			return err
		}
		clean = r.GetUpdate().GetClean()
	case *controlpb.RollbackRootfsRequest:
		if !id.Permissions.Has(permission.IsolationWrite) && !id.Permissions.Has(permission.IsolationRootfs) {
			return denied(permission.IsolationRootfs)
		}
		clean = r.Clean
	case *controlpb.UpdateProfileRequest:
		clean = r.Clean
	case *controlpb.RemoveProfileRequest:
		clean = r.Clean
	}
	// It removes the workspaces of the other clients.
	if clean != nil && !id.Permissions.Has(permission.IsolationDrain) {
		return denied(permission.IsolationDrain)
	}
	if p := requestPermission(req); p != none && !id.Permissions.Has(p) {
		return denied(p)
	}
	return nil
}
