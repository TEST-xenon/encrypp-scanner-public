package desktopbridge

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// ScanFunc runs the local scanner in-process for a canonical directory path
// and returns the JSON findings report bytes.
type ScanFunc func(ctx context.Context, folderPath string) ([]byte, error)

// ApprovalFunc previews the exact reduced payload and obtains consent for one job.
type ApprovalFunc func(ctx context.Context, job Job, payload ResultPayload) bool

// Config configures a desktop-connect session.
type Config struct {
	ServerURL      string
	AllowLocalhost bool
	PairCode       string
	FolderSpecs    []string
	ShareResults   bool
	PollInterval   time.Duration
	HTTPTimeout    time.Duration
	MaxBackoff     time.Duration
	Scanner        ScanFunc
	Approve        ApprovalFunc
}

// Run validates configuration (failing closed if ShareResults is false),
// pairs with the hosted server, registers folders without local paths, and
// polls for jobs until ctx is canceled.
func Run(ctx context.Context, cfg Config, logOut io.Writer) error {
	if !cfg.ShareResults {
		return errors.New("refusing to pair: explicit --share-results is required to upload bounded scan summaries")
	}
	if cfg.Scanner == nil {
		return errors.New("scanner function is required")
	}
	if cfg.Approve == nil {
		return errors.New("per-scan result approval is required")
	}
	baseURL, err := ValidateServerURL(cfg.ServerURL, cfg.AllowLocalhost)
	if err != nil {
		return err
	}
	folders, err := ResolveFolders(cfg.FolderSpecs)
	if err != nil {
		return err
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 5 * time.Second
	}
	if cfg.HTTPTimeout <= 0 {
		cfg.HTTPTimeout = 30 * time.Second
	}
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 60 * time.Second
	}

	folderMap := make(map[string]Folder, len(folders))
	for _, f := range folders {
		folderMap[f.ID] = f
	}

	client := NewClient(baseURL, cfg.HTTPTimeout)
	if err := client.PairClaim(ctx, cfg.PairCode); err != nil {
		return err
	}
	if logOut != nil {
		fmt.Fprintf(logOut, "paired device %s with %s\n", client.DeviceID(), baseURL)
	}

	for _, f := range folders {
		if err := client.RegisterFolder(ctx, f); err != nil {
			return err
		}
		if logOut != nil {
			fmt.Fprintf(logOut, "registered folder %s (%s)\n", f.ID, f.Label)
		}
	}

	completed := make(map[string]struct{})
	backoff := cfg.PollInterval

	for {
		jobs, err := client.GetJobs(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if logOut != nil {
				fmt.Fprintf(logOut, "poll error: %v (retrying in %s)\n", err, backoff)
			}
			if !sleepCtx(ctx, backoff) {
				return ctx.Err()
			}
			backoff *= 2
			if backoff > cfg.MaxBackoff {
				backoff = cfg.MaxBackoff
			}
			continue
		}
		backoff = cfg.PollInterval

		for _, job := range jobs {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if _, done := completed[job.ScanID]; done {
				continue
			}
			folder, ok := folderMap[job.FolderID]
			if !ok {
				if err := client.FailJob(ctx, job.ScanID, "folder_unavailable"); err == nil {
					completed[job.ScanID] = struct{}{}
				}
				if logOut != nil {
					fmt.Fprintf(logOut, "skipping job %s: unknown folder_id %q\n", job.ScanID, job.FolderID)
				}
				continue
			}
			rawJSON, err := cfg.Scanner(ctx, folder.Path)
			if err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if logOut != nil {
					fmt.Fprintf(logOut, "scan error for job %s: %v\n", job.ScanID, err)
				}
				if err := client.FailJob(ctx, job.ScanID, "scanner_failed"); err == nil {
					completed[job.ScanID] = struct{}{}
				}
				continue
			}
			payload, err := ExtractAndSanitize(rawJSON)
			if err != nil {
				if logOut != nil {
					fmt.Fprintf(logOut, "sanitize error for job %s: %v\n", job.ScanID, err)
				}
				if err := client.FailJob(ctx, job.ScanID, "scanner_failed"); err == nil {
					completed[job.ScanID] = struct{}{}
				}
				continue
			}
			if !cfg.Approve(ctx, job, payload) {
				if err := client.FailJob(ctx, job.ScanID, "sharing_declined"); err == nil {
					completed[job.ScanID] = struct{}{}
				}
				continue
			}
			if err := client.CompleteJob(ctx, job.ScanID, payload); err != nil {
				if ctx.Err() != nil {
					return ctx.Err()
				}
				if logOut != nil {
					fmt.Fprintf(logOut, "complete error for job %s: %v\n", job.ScanID, err)
				}
				continue
			}
			if len(completed) > 1024 {
				clear(completed)
			}
			completed[job.ScanID] = struct{}{}
			if logOut != nil {
				fmt.Fprintf(logOut, "completed job %s (findings=%d coverage_gaps=%d)\n",
					job.ScanID, payload.Summary.TotalFindings, payload.Summary.CoverageGaps)
			}
		}

		if !sleepCtx(ctx, cfg.PollInterval) {
			return ctx.Err()
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
