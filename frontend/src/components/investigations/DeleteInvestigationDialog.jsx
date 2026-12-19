import { Loader2, Trash2, X } from 'lucide-react';
import { Card, CardContent } from '@/components/ui/Card';
import { Button } from '@/components/ui/Button';

export function DeleteInvestigationDialog({
  isOpen,
  investigationId,
  isDeleting,
  error,
  onCancel,
  onConfirm,
}) {
  if (!isOpen) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="delete-investigation-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm"
    >
      <Card elevated className="w-full max-w-md border-risk-high/35">
        <CardContent className="space-y-4">
          <div className="flex items-start justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-lg border border-risk-high/30 bg-risk-high/15 text-risk-high-soft">
                <Trash2 className="h-4 w-4" />
              </div>
              <div>
                <h2
                  id="delete-investigation-title"
                  className="text-base font-semibold text-white"
                >
                  Delete Investigation
                </h2>
                <p className="font-mono text-xs text-slate-400">
                  {investigationId}
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => !isDeleting && onCancel()}
              aria-label="Close confirmation dialog"
              className="rounded-lg p-1 text-slate-400 hover:bg-navy-800 hover:text-white"
            >
              <X className="h-4 w-4" />
            </button>
          </div>

          <p className="text-sm leading-relaxed text-slate-300">
            Are you sure you want to permanently delete this investigation record? This action cannot be undone.
          </p>

          {error && (
            <p className="rounded-lg border border-risk-high/40 bg-risk-high/10 px-3 py-2 text-xs text-risk-high-soft">
              {error}
            </p>
          )}

          <div className="flex items-center justify-end gap-2.5 pt-2">
            <Button
              type="button"
              variant="secondary"
              size="sm"
              disabled={isDeleting}
              onClick={onCancel}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="danger"
              size="sm"
              disabled={isDeleting}
              onClick={onConfirm}
            >
              {isDeleting ? (
                <>
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                  <span>Deleting...</span>
                </>
              ) : (
                <>
                  <Trash2 className="h-3.5 w-3.5" />
                  <span>Confirm Delete</span>
                </>
              )}
            </Button>
          </div>
        </CardContent>
      </Card>
    </div>
  );
}
