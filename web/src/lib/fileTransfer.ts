export type FileTransfer = 'off' | 'download' | 'upload' | 'both';

export const FILE_TRANSFER_LABELS: Record<FileTransfer, string> = {
  off: 'Not allowed',
  download: 'Download only',
  upload: 'Upload only',
  both: 'Upload and download',
};

export function readFileTransfer(metadata: Record<string, string> | undefined): FileTransfer {
  const value = metadata?.file_transfer ?? 'off';
  return Object.hasOwn(FILE_TRANSFER_LABELS, value) ? (value as FileTransfer) : 'off';
}

/** Updates the file transfer setting and leaves every other metadata entry alone. */
export function applyFileTransfer(existing: Record<string, string> | undefined, mode: FileTransfer): Record<string, string> {
  const next: Record<string, string> = { ...existing };
  if (mode === 'off') delete next.file_transfer;
  else next.file_transfer = mode;
  return next;
}
