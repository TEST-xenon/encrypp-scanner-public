package commands

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"strings"
	"time"

	"encrypinv/internal/desktopbridge"
)

const desktopConnectUsage = `Usage: encrypp-inv desktop-connect --pair-code <code> --folder ID=PATH [--folder ID=PATH ...] --share-results [flags]

Pair this desktop scanner with the hosted Encryp server, register folder IDs
(without uploading local paths or source code bytes), poll for scan jobs, run
the local scanner in-process, then preview and approve each bounded result.
Requires an interactive terminal for per-scan approval.

Flags:
  --pair-code <code>     one-time pairing code from the hosted server (required)
  --folder ID=PATH       repeatable folder mapping (required)
  --share-results        required consent flag to upload bounded sanitized results
  --server <url>         hosted server origin (default https://encrypp.com)
  --allow-localhost      allow http://localhost for local development only
  --poll-interval <dur>  job poll interval (default 5s)`

type folderFlags []string

func (f *folderFlags) String() string { return strings.Join(*f, ",") }
func (f *folderFlags) Set(v string) error {
	*f = append(*f, v)
	return nil
}

func desktopConnectCommand() Command {
	return Command{
		Name:    "desktop-connect",
		Summary: "connect local scanner to hosted Encryp desktop bridge",
		Usage:   desktopConnectUsage,
		Run: func(ctx context.Context, env *Env, args []string) error {
			fs := flag.NewFlagSet("desktop-connect", flag.ContinueOnError)
			var pairCode string
			var serverURL string
			var allowLocalhost bool
			var shareResults bool
			var pollInterval time.Duration
			var folders folderFlags

			fs.StringVar(&pairCode, "pair-code", "", "one-time pairing code")
			fs.StringVar(&serverURL, "server", desktopbridge.DefaultServerURL, "hosted server origin")
			fs.BoolVar(&allowLocalhost, "allow-localhost", false, "allow http://localhost for development")
			fs.BoolVar(&shareResults, "share-results", false, "allow uploading bounded sanitized results")
			fs.DurationVar(&pollInterval, "poll-interval", 5*time.Second, "poll interval")
			fs.Var(&folders, "folder", "repeatable folder ID=PATH mapping")

			pos, err := parse(fs, args, desktopConnectUsage, env.Stdout)
			if err != nil {
				return err
			}
			if len(pos) > 0 {
				return usageErrorf("desktop-connect does not accept positional arguments")
			}
			if !env.StdinTTY || !env.StderrTTY {
				return usageErrorf("desktop-connect needs an interactive terminal to preview and approve each scan report")
			}

			scanner := func(callCtx context.Context, folderPath string) ([]byte, error) {
				var out, errb bytes.Buffer
				bounded := &boundedWriter{writer: &out, max: desktopbridge.MaxScanOutputBytes}
				child := *env
				child.Stdin = strings.NewReader("")
				child.Stdout, child.Stderr = bounded, &errb
				child.IsTTY, child.StdinTTY, child.StderrTTY = false, false, false
				child.Progress = nil
				code := Run(callCtx, []string{"scan", "--format", "json", "--offline", "--no-git", folderPath}, &child)
				if bounded.exceeded {
					return nil, fmt.Errorf("scan output exceeded %d bytes", desktopbridge.MaxScanOutputBytes)
				}
				if code != ExitOK && code != ExitFindings {
					msg := strings.TrimSpace(errb.String())
					if len(msg) > 256 {
						msg = msg[:256]
					}
					return nil, fmt.Errorf("scan exited with code %d: %s", code, msg)
				}
				return out.Bytes(), nil
			}

			cfg := desktopbridge.Config{
				ServerURL:      serverURL,
				AllowLocalhost: allowLocalhost,
				PairCode:       pairCode,
				FolderSpecs:    folders,
				ShareResults:   shareResults,
				PollInterval:   pollInterval,
				Scanner:        scanner,
				Approve: func(_ context.Context, job desktopbridge.Job, payload desktopbridge.ResultPayload) bool {
					preview, err := json.MarshalIndent(payload, "", "  ")
					if err != nil {
						return false
					}
					fmt.Fprintf(env.Stderr, "\nScan %s: exact reduced result to send to Encrypp:\n%s\nUpload this result? [y/N] ", job.ScanID, preview)
					answer, err := bufio.NewReader(env.Stdin).ReadString('\n')
					return err == nil && strings.EqualFold(strings.TrimSpace(answer), "y")
				},
			}
			if err := desktopbridge.Run(ctx, cfg, env.Stderr); err != nil {
				if ctx.Err() != nil {
					return err
				}
				return err
			}
			return nil
		},
	}
}
