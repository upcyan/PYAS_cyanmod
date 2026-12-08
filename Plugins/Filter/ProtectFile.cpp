
#include "DriverCommon.h"

// ---- 最近写入方环形缓冲 ----
//
// 目录监听拿不到 PID,Restart Manager 只能看到「此刻仍开着」的句柄。
// 文件写完就关的场景(解包、释放副本、编译产物)两条路都查不到,弹窗只能显示「未识别」。
// 这里在写回调里留一份「最近 128 次不同文件的写入者」,用户态按路径哈希查一次即可。
//
// 只存哈希:内核里存全路径要么动态分配(高频路径),要么每槽 2KB。
// 相邻的重复写入(同一个进程连续写同一个文件)只更新时间戳,不占新槽 ——
// 编译器/解包器那种高频场景不会把环冲干净。

typedef struct _PYAS_WRITE_ENTRY {
    ULONGLONG Hash;
    ULONGLONG Stamp;
    ULONG ProcessId;
    ULONG Valid;
} PYAS_WRITE_ENTRY;

static PYAS_WRITE_ENTRY g_WriteOwnerRing[PYAS_WRITE_RING_CAPACITY];
static KSPIN_LOCK g_WriteOwnerLock;
static ULONG g_WriteOwnerNext = 0;

VOID PyasInitializeWriteOwner(VOID) {
    RtlZeroMemory(g_WriteOwnerRing, sizeof(g_WriteOwnerRing));
    KeInitializeSpinLock(&g_WriteOwnerLock);
    g_WriteOwnerNext = 0;
}

ULONGLONG PyasHashPath(PCUNICODE_STRING Path) {
    // FNV-1a over UTF-16,先做大小写折叠 —— Windows 路径比较不区分大小写,
    // 驱动给的规范化名字与用户态拼出来的路径大小写常常不一致。
    ULONGLONG hash = 14695981039346656037ULL;
    ULONG count = Path->Length / sizeof(WCHAR);

    for (ULONG i = 0; i < count; i++) {
        WCHAR ch = Path->Buffer[i];
        ch = RtlUpcaseUnicodeChar(ch);
        hash ^= (ULONGLONG)(USHORT)ch;
        hash *= 1099511628211ULL;
    }

    return hash;
}

VOID PyasRecordWriteOwner(PCUNICODE_STRING Path, ULONG ProcessId) {
    if (!Path || !Path->Buffer || Path->Length == 0 || ProcessId == 0) return;

    ULONGLONG hash = PyasHashPath(Path);
    ULONGLONG now = KeQueryInterruptTime();
    KIRQL irql;

    KeAcquireSpinLock(&g_WriteOwnerLock, &irql);

    if (g_WriteOwnerNext > 0) {
        PYAS_WRITE_ENTRY* last = &g_WriteOwnerRing[(g_WriteOwnerNext - 1) % PYAS_WRITE_RING_CAPACITY];

        if (last->Valid && last->Hash == hash && last->ProcessId == ProcessId) {
            last->Stamp = now;
            KeReleaseSpinLock(&g_WriteOwnerLock, irql);
            return;
        }
    }

    PYAS_WRITE_ENTRY* slot = &g_WriteOwnerRing[g_WriteOwnerNext % PYAS_WRITE_RING_CAPACITY];
    slot->Hash = hash;
    slot->Stamp = now;
    slot->ProcessId = ProcessId;
    slot->Valid = 1;
    g_WriteOwnerNext++;

    KeReleaseSpinLock(&g_WriteOwnerLock, irql);
}

NTSTATUS PyasQueryWriteOwner(PCUNICODE_STRING Path, PPYAS_WRITE_OWNER_REPLY Reply) {
    if (!Path || !Path->Buffer || Path->Length == 0 || !Reply) return STATUS_INVALID_PARAMETER;

    ULONGLONG hash = PyasHashPath(Path);
    ULONGLONG best = 0;
    ULONG pid = 0;
    KIRQL irql;

    KeAcquireSpinLock(&g_WriteOwnerLock, &irql);

    for (ULONG i = 0; i < PYAS_WRITE_RING_CAPACITY; i++) {
        if (!g_WriteOwnerRing[i].Valid || g_WriteOwnerRing[i].Hash != hash) continue;

        if (g_WriteOwnerRing[i].Stamp >= best) {
            best = g_WriteOwnerRing[i].Stamp;
            pid = g_WriteOwnerRing[i].ProcessId;
        }
    }

    KeReleaseSpinLock(&g_WriteOwnerLock, irql);

    Reply->Found = best ? 1 : 0;
    Reply->ProcessId = pid;
    return STATUS_SUCCESS;
}

#include "DriverCommon.h"

static BOOLEAN BlockFileOperation(
    PFLT_CALLBACK_DATA Data, PCUNICODE_STRING Path, ULONG Operation,
    PYAS_EVENT_REQUEST Request, ACCESS_MASK AccessMask
) {
    HANDLE Pid = ULongToHandle(FltGetRequestorProcessId(Data));
    ULONG RuleCode = 0;
    BOOLEAN Kill = FALSE;
    ULONG MatchedOperations = 0;
    if (!EvaluateFileRule(Pid, Path, Operation, NULL, 0, &RuleCode, &Kill, &MatchedOperations)) {
        return FALSE;
    }

    SendMessageToUser(RuleCode, (ULONG)(ULONG_PTR)Pid, Path->Buffer, Path->Length,
        MatchedOperations, Request, AccessMask);
    QueueRuleProcessTermination(Pid, Kill);
    Data->IoStatus.Status = STATUS_ACCESS_DENIED;
    Data->IoStatus.Information = 0;
    return TRUE;
}

static BOOLEAN CanCheckFileOperation(PFLT_CALLBACK_DATA Data) {
    return Data->RequestorMode == UserMode && KeGetCurrentIrql() <= APC_LEVEL;
}

static BOOLEAN CheckFileSource(
    PFLT_CALLBACK_DATA Data, ULONG Operation,
    PYAS_EVENT_REQUEST Request = PyasEventOperation, ACCESS_MASK AccessMask = 0
) {
    PFLT_FILE_NAME_INFORMATION NameInfo = NULL;
    NTSTATUS Status = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &NameInfo);
    if (!NT_SUCCESS(Status) || !NameInfo) return FALSE;

    // 先记账再判定规则:无论这次操作最后放行还是拦截,
    // 弹窗都需要知道这个文件是谁写的(目录监听与 Restart Manager 都覆盖不到写完即关的场景)。
    if (Operation & (OP_CREATE | OP_WRITE)) {
        PyasRecordWriteOwner(&NameInfo->Name,
            (ULONG)(ULONG_PTR)FltGetRequestorProcessId(Data));
    }

    BOOLEAN Blocked = NT_SUCCESS(FltParseFileNameInformation(NameInfo)) &&
        NameInfo->Name.Buffer && NameInfo->Name.Length &&
        BlockFileOperation(Data, &NameInfo->Name, Operation, Request, AccessMask);
    FltReleaseFileNameInformation(NameInfo);
    return Blocked;
}

static BOOLEAN CheckFileDestination(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects,
    HANDLE RootDirectory, PWSTR FileName, ULONG FileNameLength, ULONG Operation,
    PYAS_EVENT_REQUEST Request
) {
    if (!FileNameLength || FileNameLength % sizeof(WCHAR)) return FALSE;

    PFLT_FILE_NAME_INFORMATION NameInfo = NULL;
    NTSTATUS Status = FltGetDestinationFileNameInformation(FltObjects->Instance,
        FltObjects->FileObject, RootDirectory, FileName, FileNameLength,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &NameInfo);
    if (!NT_SUCCESS(Status) || !NameInfo) return FALSE;

    BOOLEAN Blocked = NameInfo->Name.Buffer && NameInfo->Name.Length &&
        BlockFileOperation(Data, &NameInfo->Name, Operation, Request, 0);
    FltReleaseFileNameInformation(NameInfo);
    return Blocked;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_PreCreate(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    ULONG Options = Data->Iopb->Parameters.Create.Options;
    ULONG Disposition = (Options >> 24) & 0xFF;
    ACCESS_MASK DesiredAccess = Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess;

    ULONG Operation = 0;
    if (Disposition == FILE_CREATE || Disposition == FILE_SUPERSEDE ||
        Disposition == FILE_OVERWRITE || Disposition == FILE_OVERWRITE_IF ||
        Disposition == FILE_OPEN_IF) {
        Operation |= OP_CREATE;
    }
    if (Disposition == FILE_SUPERSEDE || Disposition == FILE_OVERWRITE ||
        Disposition == FILE_OVERWRITE_IF ||
        (DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
            FILE_WRITE_ATTRIBUTES | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL))) {
        Operation |= OP_WRITE;
    }
    if ((DesiredAccess & (DELETE | FILE_DELETE_CHILD)) || (Options & FILE_DELETE_ON_CLOSE)) {
        Operation |= OP_DELETE;
    }

    return Operation && CheckFileSource(Data, Operation, PyasEventFileCreateOrOpen, DesiredAccess) ?
        FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_PreSetInfo(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data)) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    const auto& Parameters = Data->Iopb->Parameters.SetFileInformation;
    ULONG Operation = 0;
    BOOLEAN Rename = FALSE;
    BOOLEAN Link = FALSE;

    switch (Parameters.FileInformationClass) {
    case FileDispositionInformation:
        Operation = OP_DELETE;
        break;
    case FileDispositionInformationEx:
        if (Parameters.Length >= sizeof(FILE_DISPOSITION_INFORMATION_EX) && Parameters.InfoBuffer &&
            (((PFILE_DISPOSITION_INFORMATION_EX)Parameters.InfoBuffer)->Flags & FILE_DISPOSITION_DELETE)) {
            Operation = OP_DELETE;
        }
        break;
    case FileRenameInformation:
    case FileRenameInformationEx:
        Operation = OP_RENAME;
        Rename = TRUE;
        break;
    case FileLinkInformation:
    case FileLinkInformationEx:
        Link = TRUE;
        Operation = OP_CREATE;
        break;
    case FileEndOfFileInformation:
    case FileAllocationInformation:
    case FileValidDataLengthInformation:
        Operation = OP_WRITE;
        break;
    default:
        break;
    }

    PYAS_EVENT_REQUEST Request = Rename ? PyasEventFileRename :
        (Link ? PyasEventFileLink : PyasEventOperation);
    if (Operation && CheckFileSource(Data, Operation, Request)) return FLT_PREOP_COMPLETE;
    if (Rename && Parameters.InfoBuffer && Parameters.Length >= FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName)) {
        auto Info = (PFILE_RENAME_INFORMATION)Parameters.InfoBuffer;
        if (Info->FileNameLength <= Parameters.Length - FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) &&
            CheckFileDestination(Data, FltObjects, Info->RootDirectory, Info->FileName,
                Info->FileNameLength, OP_RENAME | OP_CREATE | OP_WRITE, Request)) {
            return FLT_PREOP_COMPLETE;
        }
    }
    if (Link && Parameters.InfoBuffer && Parameters.Length >= FIELD_OFFSET(FILE_LINK_INFORMATION, FileName)) {
        auto Info = (PFILE_LINK_INFORMATION)Parameters.InfoBuffer;
        if (Info->FileNameLength <= Parameters.Length - FIELD_OFFSET(FILE_LINK_INFORMATION, FileName) &&
            CheckFileDestination(Data, FltObjects, Info->RootDirectory, Info->FileName,
                Info->FileNameLength, OP_CREATE | OP_WRITE, Request)) {
            return FLT_PREOP_COMPLETE;
        }
    }

    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_PreWrite(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data) || !Data->Iopb->Parameters.Write.Length ||
        (Data->Iopb->IrpFlags & (IRP_PAGING_IO | IRP_SYNCHRONOUS_PAGING_IO))) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    return CheckFileSource(Data, OP_WRITE) ? FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_SetSecurity(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    return CanCheckFileOperation(Data) && CheckFileSource(Data, OP_WRITE) ?
        FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS ProtectFile_FileSystemControl(
    PFLT_CALLBACK_DATA Data, PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    if (!CanCheckFileOperation(Data) || Data->Iopb->MinorFunction != IRP_MN_USER_FS_REQUEST) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    switch (Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode) {
    case FSCTL_SET_ZERO_DATA:
    case FSCTL_OFFLOAD_WRITE:
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE:
    case FSCTL_DUPLICATE_EXTENTS_TO_FILE_EX:
    case FSCTL_SET_REPARSE_POINT:
    case FSCTL_DELETE_REPARSE_POINT:
        return CheckFileSource(Data, OP_WRITE, PyasEventFileSystemControl,
            Data->Iopb->Parameters.FileSystemControl.Common.FsControlCode) ?
            FLT_PREOP_COMPLETE : FLT_PREOP_SUCCESS_NO_CALLBACK;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
}

