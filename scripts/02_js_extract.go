// Phase 2: JS Analysis — concurrent JS file fetching + keyword extraction
// Extracts: API endpoints, secrets, API keys, env vars, tokens, internal URLs
//
// Usage:
//   go run scripts/02_js_extract.go -input recon/example.com/js-files.txt -output recon/example.com/js-analysis/
//   go run scripts/02_js_extract.go -input recon/example.com/js-files.txt -output recon/example.com/js-analysis/ -workers 50 -headers "X-HackerOne-Research:username"

package main

import (
	"bufio"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// ─── Patterns ─────────────────────────────────────────────────────────────────

var endpointPatterns = []*regexp.Regexp{
	regexp.MustCompile(`["'` + "`" + `](/api/[^"'` + "`" + `\s]{3,})["'` + "`" + `]`),
	regexp.MustCompile(`["'` + "`" + `](/v\d+/[^"'` + "`" + `\s]{3,})["'` + "`" + `]`),
	regexp.MustCompile(`["'` + "`" + `](/graphql[^"'` + "`" + `\s]*)["'` + "`" + `]`),
	regexp.MustCompile(`fetch\(["'` + "`" + `]([^"'` + "`" + `\s]{3,})["'` + "`" + `]`),
	regexp.MustCompile(`axios\.(get|post|put|delete|patch)\(["'` + "`" + `]([^"'` + "`" + `\s]{3,})["'` + "`" + `]`),
	regexp.MustCompile(`url:\s*["'` + "`" + `]([^"'` + "`" + `\s]{5,})["'` + "`" + `]`),
	regexp.MustCompile(`path:\s*["'` + "`" + `](/[^"'` + "`" + `\s]{3,})["'` + "`" + `]`),
	regexp.MustCompile(`endpoint:\s*["'` + "`" + `]([^"'` + "`" + `\s]{5,})["'` + "`" + `]`),
	regexp.MustCompile(`baseURL:\s*["'` + "`" + `](https?://[^"'` + "`" + `\s]{5,})["'` + "`" + `]`),
	regexp.MustCompile(`API_URL['":\s=]+["'` + "`" + `](https?://[^"'` + "`" + `\s]+)["'` + "`" + `]`),
}

var secretPatterns = []struct {
	name    string
	pattern *regexp.Regexp
}{
	// Generic API keys
	{"api_key", regexp.MustCompile(`(?i)(api[_-]?key|apikey)['":\s=]+["']([A-Za-z0-9\-_]{20,})["']`)},
	{"secret_key", regexp.MustCompile(`(?i)(secret[_-]?key|client[_-]?secret)['":\s=]+["']([A-Za-z0-9\-_+/]{20,})["']`)},
	{"access_token", regexp.MustCompile(`(?i)(access[_-]?token|bearer[_-]?token)['":\s=]+["']([A-Za-z0-9\-_\.]{20,})["']`)},
	{"auth_token", regexp.MustCompile(`(?i)(auth[_-]?token|authorization)['":\s=]+["']([A-Za-z0-9\-_\.]{20,})["']`)},

	// Service-specific
	{"google_maps", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{"google_oauth", regexp.MustCompile(`[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com`)},
	{"stripe_live", regexp.MustCompile(`sk_live_[0-9a-zA-Z]{24,}`)},
	{"stripe_pub", regexp.MustCompile(`pk_live_[0-9a-zA-Z]{24,}`)},
	{"twilio_sid", regexp.MustCompile(`AC[a-z0-9]{32}`)},
	{"twilio_auth", regexp.MustCompile(`(?i)twilio['":\s=]+["']([a-z0-9]{32})["']`)},
	{"sendgrid", regexp.MustCompile(`SG\.[a-zA-Z0-9\-_]{22}\.[a-zA-Z0-9\-_]{43}`)},
	{"mailgun", regexp.MustCompile(`key-[0-9a-zA-Z]{32}`)},
	{"aws_access_key", regexp.MustCompile(`AKIA[0-9A-Z]{16}`)},
	{"aws_secret", regexp.MustCompile(`(?i)aws[_-]?secret['":\s=]+["']([A-Za-z0-9/+=]{40})["']`)},
	{"firebase", regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)},
	{"github_token", regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{36}`)},
	{"jwt", regexp.MustCompile(`eyJ[A-Za-z0-9\-_=]+\.[A-Za-z0-9\-_=]+\.?[A-Za-z0-9\-_.+/=]*`)},

	// Sentry DSN
	{"sentry_dsn", regexp.MustCompile(`https://[a-f0-9]{32}@[a-zA-Z0-9\-\.]+/\d+`)},

	// Internal URLs
	{"internal_url", regexp.MustCompile(`https?://[a-z0-9\-]+\.(svc\.cluster\.local|internal|corp|local|beta\.[a-z]+\.org)[^"'\s]*`)},
	{"cluster_dns", regexp.MustCompile(`[a-z0-9\-]+\.[a-z0-9\-]+\.svc\.cluster\.local(:\d+)?`)},

	// Password/credential patterns
	{"password", regexp.MustCompile(`(?i)(password|passwd|pwd)['":\s=]+["']([^"']{8,})["']`)},
	{"private_key", regexp.MustCompile(`-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
}

var envVarPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(process\.env\.[A-Z_]{3,}|window\.__env\.[A-Z_]{3,})`),
	regexp.MustCompile(`(?i)NEXT_PUBLIC_[A-Z_]+=["']([^"']+)["']`),
	regexp.MustCompile(`(?i)REACT_APP_[A-Z_]+=["']([^"']+)["']`),
	regexp.MustCompile(`(?i)VITE_[A-Z_]+=["']([^"']+)["']`),
	regexp.MustCompile(`"environment":\s*\{[^}]{10,}\}`),
	regexp.MustCompile(`window\.__NEXT_DATA__\s*=\s*\{`),
	regexp.MustCompile(`<script[^>]+id=["']environment[^"']*["'][^>]*>([\s\S]{0,2000}?)</script>`),
}

// ─── Types ────────────────────────────────────────────────────────────────────

type Finding struct {
	Source string
	Type   string
	Value  string
}

type Result struct {
	URL      string
	Findings []Finding
	Error    string
}

// ─── HTTP Client ──────────────────────────────────────────────────────────────

func buildClient(headers map[string]string) *http.Client {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: 20,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			for k, v := range headers {
				req.Header.Set(k, v)
			}
			return nil
		},
	}
}

func fetchJS(client *http.Client, url string, headers map[string]string) (string, error) {
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 10*1024*1024)) // 10MB cap
	if err != nil {
		return "", err
	}
	return string(body), nil
}

// ─── Extraction ───────────────────────────────────────────────────────────────

func extractAll(url, content string) []Finding {
	var findings []Finding
	seen := map[string]bool{}

	add := func(ftype, value string) {
		key := ftype + ":" + value
		if !seen[key] && len(strings.TrimSpace(value)) > 3 {
			seen[key] = true
			findings = append(findings, Finding{Source: url, Type: ftype, Value: strings.TrimSpace(value)})
		}
	}

	// Endpoints
	for _, pat := range endpointPatterns {
		matches := pat.FindAllStringSubmatch(content, -1)
		for _, m := range matches {
			val := m[len(m)-1]
			if len(val) > 3 && !strings.Contains(val, " ") {
				add("endpoint", val)
			}
		}
	}

	// Secrets
	for _, sp := range secretPatterns {
		matches := sp.pattern.FindAllStringSubmatch(content, -1)
		for _, m := range matches {
			val := m[len(m)-1]
			if len(val) > 5 {
				add(sp.name, val)
			}
		}
	}

	// Env vars — capture surrounding context (50 chars)
	for _, pat := range envVarPatterns {
		locs := pat.FindAllStringIndex(content, -1)
		for _, loc := range locs {
			start := loc[0]
			end := loc[1] + 100
			if end > len(content) {
				end = len(content)
			}
			add("env_var", strings.TrimSpace(content[start:end]))
		}
	}

	// Next.js action IDs
	actionPat := regexp.MustCompile(`["'][0-9a-f]{40,42}["']`)
	for _, m := range actionPat.FindAllString(content, -1) {
		add("nextjs_action_id", strings.Trim(m, `"'`))
	}

	// OAuth / PKCE params
	oauthPat := regexp.MustCompile(`(?i)(client_id|client_secret|redirect_uri|code_challenge|response_type)['":\s=]+["']([^"'\s]{3,})["']`)
	for _, m := range oauthPat.FindAllStringSubmatch(content, -1) {
		add("oauth_param", m[1]+"="+m[2])
	}

	return findings
}

// ─── Worker ───────────────────────────────────────────────────────────────────

func worker(client *http.Client, headers map[string]string, jobs <-chan string, results chan<- Result, wg *sync.WaitGroup) {
	defer wg.Done()
	for url := range jobs {
		content, err := fetchJS(client, url, headers)
		if err != nil {
			results <- Result{URL: url, Error: err.Error()}
			continue
		}
		findings := extractAll(url, content)
		results <- Result{URL: url, Findings: findings}
	}
}

// ─── Main ─────────────────────────────────────────────────────────────────────

func main() {
	inputFile := flag.String("input", "", "File containing JS URLs (one per line)")
	outputDir := flag.String("output", "js-analysis", "Output directory")
	workers := flag.Int("workers", 30, "Concurrent workers")
	headersFlag := flag.String("headers", "", "Extra headers: 'Key:Value,Key2:Value2'")
	flag.Parse()

	if *inputFile == "" {
		fmt.Fprintln(os.Stderr, "Usage: go run 02_js_extract.go -input js-files.txt -output js-analysis/")
		os.Exit(1)
	}

	// Parse extra headers
	headers := map[string]string{
		"User-Agent": "Mozilla/5.0 (Security Research)",
	}
	if *headersFlag != "" {
		for _, pair := range strings.Split(*headersFlag, ",") {
			parts := strings.SplitN(pair, ":", 2)
			if len(parts) == 2 {
				headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
			}
		}
	}

	// Read URL list
	f, err := os.Open(*inputFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Cannot open %s: %v\n", *inputFile, err)
		os.Exit(1)
	}
	defer f.Close()

	var urls []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && strings.HasPrefix(line, "http") {
			urls = append(urls, line)
		}
	}

	if len(urls) == 0 {
		fmt.Fprintln(os.Stderr, "[!] No URLs found in input file")
		os.Exit(0)
	}

	fmt.Printf("[*] Processing %d JS files with %d workers...\n", len(urls), *workers)

	// Setup output
	if err := os.MkdirAll(*outputDir, 0755); err != nil {
		fmt.Fprintf(os.Stderr, "[ERROR] Cannot create output dir: %v\n", err)
		os.Exit(1)
	}

	// Launch workers
	client := buildClient(headers)
	jobs := make(chan string, len(urls))
	results := make(chan Result, len(urls))
	var wg sync.WaitGroup

	for i := 0; i < *workers; i++ {
		wg.Add(1)
		go worker(client, headers, jobs, results, &wg)
	}

	for _, u := range urls {
		jobs <- u
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(results)
	}()

	// Collect results
	byType := map[string][]string{
		"endpoint":        {},
		"api_key":         {},
		"secret_key":      {},
		"access_token":    {},
		"google_maps":     {},
		"stripe_live":     {},
		"aws_access_key":  {},
		"sentry_dsn":      {},
		"internal_url":    {},
		"jwt":             {},
		"env_var":         {},
		"nextjs_action_id": {},
		"oauth_param":     {},
		"other_secret":    {},
	}

	seenGlobal := map[string]bool{}
	errCount := 0
	processed := 0

	for r := range results {
		processed++
		if processed%50 == 0 {
			fmt.Printf("  [%d/%d] processed...\r", processed, len(urls))
		}
		if r.Error != "" {
			errCount++
			continue
		}
		for _, f := range r.Findings {
			key := f.Type + ":" + f.Value
			if seenGlobal[key] {
				continue
			}
			seenGlobal[key] = true

			line := fmt.Sprintf("[%s] %s", f.Source, f.Value)
			bucket := "other_secret"
			for k := range byType {
				if k == f.Type {
					bucket = k
					break
				}
			}
			byType[bucket] = append(byType[bucket], line)
		}
	}

	fmt.Printf("\n[✓] Done. %d processed, %d errors.\n\n", processed, errCount)

	// Write output files
	fileMap := map[string]string{
		"endpoint":         "endpoints.txt",
		"api_key":          "secrets.txt",
		"secret_key":       "secrets.txt",
		"access_token":     "secrets.txt",
		"google_maps":      "api-keys.txt",
		"stripe_live":      "api-keys.txt",
		"aws_access_key":   "api-keys.txt",
		"sentry_dsn":       "api-keys.txt",
		"internal_url":     "internal-urls.txt",
		"jwt":              "secrets.txt",
		"env_var":          "env-vars.txt",
		"nextjs_action_id": "nextjs-actions.txt",
		"oauth_param":      "oauth-params.txt",
		"other_secret":     "secrets.txt",
	}

	written := map[string][]string{}
	for bucket, lines := range byType {
		if len(lines) == 0 {
			continue
		}
		fname := fileMap[bucket]
		written[fname] = append(written[fname], lines...)
	}

	totals := map[string]int{}
	for fname, lines := range written {
		sort.Strings(lines)
		outPath := filepath.Join(*outputDir, fname)
		out, err := os.Create(outPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[ERROR] %v\n", err)
			continue
		}
		for _, line := range lines {
			fmt.Fprintln(out, line)
		}
		out.Close()
		totals[fname] = len(lines)
		fmt.Printf("  [✓] %-30s → %d findings\n", fname, len(lines))
	}

	fmt.Printf("\n[→] Next: python3 scripts/03_surface_map.py --hosts recon/.../live-hosts.txt --js-dir %s --output recon/.../surface.json\n", *outputDir)
}
