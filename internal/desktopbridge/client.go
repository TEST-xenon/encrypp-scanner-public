package desktopbridge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultServerURL is the hosted Encryp server origin.
	DefaultServerURL = "https://encrypp.com"
	maxResponseBytes = 1 << 20
)

// Folder maps a logical folder_id to a canonical local directory path.
// Only ID and Label are ever sent to the hosted server.
type Folder struct {
	ID    string
	Path  string
	Label string
}

// ValidateServerURL ensures the server origin uses HTTPS (or localhost when allowLocalhost is true).
func ValidateServerURL(raw string, allowLocalhost bool) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("server URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid server URL: %w", err)
	}
	if u.Host == "" {
		return "", errors.New("server URL must include a host")
	}
	if u.User != nil {
		return "", errors.New("server URL must not include userinfo")
	}
	if u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("server URL must be an origin without path, query, or fragment")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	isLocal := host == "localhost" || host == "127.0.0.1" || host == "::1"
	if scheme != "https" {
		if !(allowLocalhost && scheme == "http" && isLocal) {
			return "", errors.New("server URL must use https (http localhost requires --allow-localhost)")
		}
	}
	return strings.TrimRight(u.String(), "/"), nil
}

// ResolveFolders parses repeatable ID=PATH specs, verifies real directories,
// canonicalizes paths, and rejects ambiguous duplicate folder IDs.
func ResolveFolders(specs []string) ([]Folder, error) {
	if len(specs) == 0 {
		return nil, errors.New("at least one --folder ID=PATH is required")
	}
	seen := make(map[string]struct{}, len(specs))
	folders := make([]Folder, 0, len(specs))
	for _, spec := range specs {
		id, p, ok := strings.Cut(spec, "=")
		if !ok {
			return nil, fmt.Errorf("invalid --folder %q: expected ID=PATH", spec)
		}
		id = strings.TrimSpace(id)
		p = strings.TrimSpace(p)
		if id == "" || p == "" {
			return nil, fmt.Errorf("invalid --folder %q: id and path must be non-empty", spec)
		}
		if strings.ContainsAny(id, "/\\ \t\r\n") || len(id) > 64 {
			return nil, fmt.Errorf("invalid folder ID %q", id)
		}
		if _, dup := seen[id]; dup {
			return nil, fmt.Errorf("duplicate folder ID %q", id)
		}
		abs, err := filepath.Abs(p)
		if err != nil {
			return nil, fmt.Errorf("canonicalize folder %q: %w", id, err)
		}
		canon, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, fmt.Errorf("resolve folder %q: %w", id, err)
		}
		info, err := os.Stat(canon)
		if err != nil {
			return nil, fmt.Errorf("stat folder %q: %w", id, err)
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("folder %q is not a directory", id)
		}
		label := id
		seen[id] = struct{}{}
		folders = append(folders, Folder{ID: id, Path: canon, Label: label})
	}
	return folders, nil
}

// Client communicates with the hosted desktop bridge endpoints.
// deviceToken is kept in memory only and never logged or written to disk.
type Client struct {
	baseURL     string
	httpClient  *http.Client
	deviceToken string
	deviceID    string
}

// NewClient constructs a Client for a validated server URL.
func NewClient(baseURL string, timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		httpClient: &http.Client{
			Timeout:       timeout,
			CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// DeviceID returns the paired device ID (never the token).
func (c *Client) DeviceID() string {
	return c.deviceID
}

type pairClaimRequest struct {
	PairCode string `json:"pair_code"`
}

type pairClaimResponse struct {
	DeviceToken string `json:"device_token"`
	DeviceID    string `json:"device_id"`
}

// PairClaim exchanges a pair code for an in-memory device token and device ID.
func (c *Client) PairClaim(ctx context.Context, pairCode string) error {
	pairCode = strings.TrimSpace(pairCode)
	if pairCode == "" {
		return errors.New("pair code is required")
	}
	var resp pairClaimResponse
	if err := c.doJSON(ctx, http.MethodPost, "/desktop/pair/claim", pairClaimRequest{PairCode: pairCode}, &resp, false); err != nil {
		return fmt.Errorf("pair claim: %s", strings.ReplaceAll(err.Error(), pairCode, "[REDACTED]"))
	}
	if strings.TrimSpace(resp.DeviceToken) == "" {
		return errors.New("pair claim returned empty device_token")
	}
	c.deviceToken = resp.DeviceToken
	c.deviceID = sanitizeField(resp.DeviceID, 128)
	return nil
}

type registerFolderRequest struct {
	FolderID string `json:"folder_id"`
	Label    string `json:"label"`
}

// RegisterFolder registers a folder ID and sanitized label (never a local path).
func (c *Client) RegisterFolder(ctx context.Context, f Folder) error {
	body := registerFolderRequest{
		FolderID: f.ID,
		Label:    f.Label,
	}
	if err := c.doJSON(ctx, http.MethodPost, "/desktop/folders", body, nil, true); err != nil {
		return fmt.Errorf("register folder %q: %w", f.ID, err)
	}
	return nil
}

type jobsResponse struct {
	Jobs []Job `json:"jobs"`
}

// GetJobs fetches pending scan jobs for the paired device.
func (c *Client) GetJobs(ctx context.Context) ([]Job, error) {
	var resp jobsResponse
	if err := c.doJSON(ctx, http.MethodGet, "/desktop/jobs", nil, &resp, true); err != nil {
		return nil, fmt.Errorf("get jobs: %w", err)
	}
	return resp.Jobs, nil
}

// CompleteJob uploads bounded sanitized results for a scan job.
func (c *Client) CompleteJob(ctx context.Context, scanID string, payload ResultPayload) error {
	scanID = strings.TrimSpace(scanID)
	if scanID == "" {
		return errors.New("scan_id is required")
	}
	endpoint := "/desktop/jobs/" + url.PathEscape(scanID) + "/complete"
	if err := c.doJSON(ctx, http.MethodPost, endpoint, payload, nil, true); err != nil {
		return fmt.Errorf("complete job %q: %w", scanID, err)
	}
	return nil
}

// FailJob marks a job terminal without uploading scanner output or local paths.
func (c *Client) FailJob(ctx context.Context, scanID, reason string) error {
	scanID = strings.TrimSpace(scanID)
	if scanID == "" {
		return errors.New("scan_id is required")
	}
	switch reason {
	case "scanner_failed", "sharing_declined", "folder_unavailable", "scan_timed_out":
	default:
		return errors.New("invalid failure reason")
	}
	endpoint := "/desktop/jobs/" + url.PathEscape(scanID) + "/fail"
	if err := c.doJSON(ctx, http.MethodPost, endpoint, map[string]string{"reason": reason}, nil, true); err != nil {
		return fmt.Errorf("fail job %q: %w", scanID, err)
	}
	return nil
}

func (c *Client) doJSON(ctx context.Context, method, endpoint string, reqBody any, respBody any, withAuth bool) error {
	var reader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		reader = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+endpoint, reader)
	if err != nil {
		return c.redactErr(err)
	}
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if withAuth {
		if c.deviceToken == "" {
			return errors.New("device is not paired")
		}
		req.Header.Set("Authorization", "Bearer "+c.deviceToken)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return c.redactErr(err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return c.redactErr(err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 256 {
			msg = msg[:256]
		}
		msg = c.redact(msg)
		if msg == "" {
			return fmt.Errorf("server returned HTTP %d", resp.StatusCode)
		}
		return fmt.Errorf("server returned HTTP %d: %s", resp.StatusCode, msg)
	}
	if respBody != nil && len(bytes.TrimSpace(body)) > 0 {
		if err := json.Unmarshal(body, respBody); err != nil {
			return fmt.Errorf("decode response: %w", c.redactErr(err))
		}
	}
	return nil
}

func (c *Client) redact(s string) string {
	if c.deviceToken == "" {
		return s
	}
	return strings.ReplaceAll(s, c.deviceToken, "[REDACTED]")
}

func (c *Client) redactErr(err error) error {
	if err == nil || c.deviceToken == "" {
		return err
	}
	return errors.New(c.redact(err.Error()))
}
