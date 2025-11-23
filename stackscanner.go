package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/spaolacci/murmur3"
)

const defaultUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"

// Isi sendiri kalau lo udah kumpulin DB favicon mmh3 → tech
var faviconDB = map[uint32]string{
	// Contoh:
	// 1234567890: "SomeVendor Portal",
}

type TechStack struct {
	URL          string            `json:"url"`
	FinalURL     string            `json:"final_url"`
	Headers      map[string]string `json:"headers"`
	Frontend     []string          `json:"frontend"`
	Backend      []string          `json:"backend"`
	CMS          []string          `json:"cms"`
	Analytics    []string          `json:"analytics"`
	SSLValid     bool              `json:"ssl_valid"`
	SSLIssuer    string            `json:"ssl_issuer"`
	PoweredBy    string            `json:"powered_by"`
	XPoweredBy   string            `json:"x_powered_by"`
	CDNGuess     []string          `json:"cdn_guess"`
	IPs          []string          `json:"ips"`
	ReverseDNS   []string          `json:"reverse_dns"`
	CNAME        string            `json:"cname"`
	HostingGuess []string          `json:"hosting_guess"`
	FaviconSHA1  string            `json:"favicon_sha1"`
	FaviconMMH3  uint32            `json:"favicon_mmh3"`
	FaviconLabel string            `json:"favicon_label"`
}

func main() {
	var (
		verbose bool
		asJSON  bool
	)

	flag.BoolVar(&verbose, "v", false, "verbose mode (debug logs to stderr)")
	flag.BoolVar(&asJSON, "json", false, "output JSON instead of human-readable text")
	flag.Parse()

	if flag.NArg() < 1 {
		fmt.Println("Usage:")
		fmt.Println("  stackscanner_v3 [-v] [-json] <url>")
		os.Exit(1)
	}

	target := flag.Arg(0)
	if verbose {
		log.Printf("[*] Scanning target: %s\n", target)
	}

	info, err := scan(target, verbose)
	if err != nil {
		log.Fatalf("scan failed: %v\n", err)
	}

	if asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(info); err != nil {
			log.Fatalf("json encode failed: %v\n", err)
		}
		return
	}

	printHuman(info)
}

func scan(rawURL string, verbose bool) (*TechStack, error) {
	normalized := normalizeURL(rawURL)
	if verbose {
		log.Printf("[*] Normalized URL: %s\n", normalized)
	}

	resp, err := fetch(normalized)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	finalURL := resp.Request.URL.String()
	host := resp.Request.URL.Hostname()
	if verbose {
		log.Printf("[*] Final URL after redirects: %s (host: %s)\n", finalURL, host)
	}

	headers := extractHeaders(resp)
	backend, poweredBy, xPoweredBy := detectFromHeaders(headers)

	bodyBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	htmlLower := strings.ToLower(string(bodyBytes))

	if verbose {
		log.Printf("[*] HTML size: %d bytes\n", len(bodyBytes))
	}

	doc, err := goquery.NewDocumentFromReader(bytes.NewReader(bodyBytes))
	if err != nil {
		return nil, err
	}
	frontend, cms, analytics := detectFromHTML(doc, htmlLower)

	sslValid, issuer := checkTLS(host)
	if verbose {
		log.Printf("[*] TLS: valid=%v issuer=%s\n", sslValid, issuer)
	}

	ips, cname, reverse, cdnGuess, hostingGuess := dnsLookup(host, verbose)
	favSHA, favMMH, favLabel := hashFavicon(finalURL, verbose)

	ts := &TechStack{
		URL:          rawURL,
		FinalURL:     finalURL,
		Headers:      headers,
		Frontend:     frontend,
		Backend:      unique(backend),
		CMS:          cms,
		Analytics:    analytics,
		SSLValid:     sslValid,
		SSLIssuer:    issuer,
		PoweredBy:    poweredBy,
		XPoweredBy:   xPoweredBy,
		CDNGuess:     cdnGuess,
		IPs:          ips,
		ReverseDNS:   reverse,
		CNAME:        cname,
		HostingGuess: hostingGuess,
		FaviconSHA1:  favSHA,
		FaviconMMH3:  favMMH,
		FaviconLabel: favLabel,
	}

	return ts, nil
}

func normalizeURL(target string) string {
	target = strings.TrimSpace(target)
	if !strings.HasPrefix(target, "http://") && !strings.HasPrefix(target, "https://") {
		// prefer HTTPS dulu
		target = "https://" + target
	}
	return target
}

func fetch(target string) (*http.Response, error) {
	client := &http.Client{
		Timeout: 15 * time.Second,
	}
	req, err := http.NewRequest("GET", target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", defaultUA)
	return client.Do(req)
}

func extractHeaders(resp *http.Response) map[string]string {
	headers := make(map[string]string)
	for k, v := range resp.Header {
		headers[k] = strings.Join(v, ", ")
	}
	return headers
}

func detectFromHeaders(headers map[string]string) (backend []string, poweredBy, xPoweredBy string) {
	if val, ok := headers["Server"]; ok && val != "" {
		backend = append(backend, val)
	}
	if val, ok := headers["X-Powered-By"]; ok && val != "" {
		xPoweredBy = val
		backend = append(backend, val)
	}
	if val, ok := headers["Powered-By"]; ok && val != "" {
		poweredBy = val
		backend = append(backend, val)
	}
	return
}

func detectFromHTML(doc *goquery.Document, html string) (frontend []string, cms []string, analytics []string) {
	// Script src based detection
	doc.Find("script").Each(func(i int, s *goquery.Selection) {
		src, exists := s.Attr("src")
		if !exists {
			return
		}
		src = strings.ToLower(src)

		if strings.Contains(src, "jquery") {
			frontend = append(frontend, "jQuery")
		}
		if strings.Contains(src, "react") {
			frontend = append(frontend, "React")
		}
		if strings.Contains(src, "angular") {
			frontend = append(frontend, "Angular")
		}
		if strings.Contains(src, "vue") {
			frontend = append(frontend, "Vue.js")
		}
		if strings.Contains(src, "swiper") {
			frontend = append(frontend, "Swiper")
		}
		if strings.Contains(src, "elementor") {
			cms = append(cms, "Elementor")
		}
	})

	// CMS / platform from raw HTML
	if strings.Contains(html, "wp-content") || strings.Contains(html, "wp-includes") {
		cms = append(cms, "WordPress")
	}
	if strings.Contains(html, "wp-json") {
		cms = append(cms, "WordPress REST API")
	}
	if strings.Contains(html, "elementor-") {
		cms = append(cms, "Elementor")
	}
	if strings.Contains(html, "drupal.settings") || strings.Contains(html, "drupal.js") {
		cms = append(cms, "Drupal")
	}
	if strings.Contains(html, "content=\"joomla!") {
		cms = append(cms, "Joomla")
	}

	// Analytics / trackers
	if strings.Contains(html, "www.googletagmanager.com") {
		analytics = append(analytics, "Google Tag Manager")
	}
	if strings.Contains(html, "www.google-analytics.com") || strings.Contains(html, "gtag(") {
		analytics = append(analytics, "Google Analytics")
	}
	if strings.Contains(html, "www.clarity.ms") || strings.Contains(html, "clarity(") {
		analytics = append(analytics, "Microsoft Clarity")
	}
	if strings.Contains(html, "connect.facebook.net") && strings.Contains(html, "fbq(") {
		analytics = append(analytics, "Meta/Facebook Pixel")
	}
	if strings.Contains(html, "www.hotjar.com") {
		analytics = append(analytics, "Hotjar")
	}
	if strings.Contains(html, "www.recaptcha.net") || strings.Contains(html, "www.google.com/recaptcha") {
		analytics = append(analytics, "Google reCAPTCHA")
	}

	frontend = unique(frontend)
	cms = unique(cms)
	analytics = unique(analytics)
	return
}

func checkTLS(host string) (bool, string) {
	if host == "" {
		return false, ""
	}
	conn, err := tls.Dial("tcp", host+":443", &tls.Config{
		ServerName: host,
	})
	if err != nil {
		return false, ""
	}
	defer conn.Close()

	state := conn.ConnectionState()
	if len(state.PeerCertificates) > 0 {
		cert := state.PeerCertificates[0]
		return true, cert.Issuer.CommonName
	}
	return true, ""
}

func dnsLookup(host string, verbose bool) (ips []string, cname string, reverse []string, cdnGuess, hostingGuess []string) {
	if host == "" {
		return
	}

	cname, _ = net.LookupCNAME(host)

	ipObjs, _ := net.LookupIP(host)
	for _, ip := range ipObjs {
		if ipv4 := ip.To4(); ipv4 != nil {
			s := ipv4.String()
			ips = append(ips, s)
			ptrs, _ := net.LookupAddr(s)
			for _, p := range ptrs {
				reverse = append(reverse, strings.TrimSuffix(p, "."))
			}
		}
	}

	lcname := strings.ToLower(cname)

	// Simple CDN hints from CNAME
	if strings.Contains(lcname, "cloudflare") {
		cdnGuess = append(cdnGuess, "Cloudflare")
	}
	if strings.Contains(lcname, "akamai") {
		cdnGuess = append(cdnGuess, "Akamai")
	}
	if strings.Contains(lcname, "fastly") {
		cdnGuess = append(cdnGuess, "Fastly")
	}
	if strings.Contains(lcname, "cloudfront") || strings.Contains(lcname, "amazonaws") {
		cdnGuess = append(cdnGuess, "AWS / CloudFront")
	}

	// Hosting guess dari CNAME + rDNS
	all := strings.ToLower(cname + " " + strings.Join(reverse, " "))
	if strings.Contains(all, "google") {
		hostingGuess = append(hostingGuess, "Google / Google Cloud (guess)")
	}
	if strings.Contains(all, "cloudflare") {
		hostingGuess = append(hostingGuess, "Cloudflare (guess)")
	}
	if strings.Contains(all, "ovh") {
		hostingGuess = append(hostingGuess, "OVH (guess)")
	}
	if strings.Contains(all, "digitalocean") {
		hostingGuess = append(hostingGuess, "DigitalOcean (guess)")
	}
	if strings.Contains(all, "azure") || strings.Contains(all, "microsoft") {
		hostingGuess = append(hostingGuess, "Microsoft Azure (guess)")
	}

	ips = unique(ips)
	reverse = unique(reverse)
	cdnGuess = unique(cdnGuess)
	hostingGuess = unique(hostingGuess)

	if verbose {
		log.Printf("[*] DNS: cname=%s ips=%v rdns=%v\n", cname, ips, reverse)
	}

	return
}

func hashFavicon(pageURL string, verbose bool) (string, uint32, string) {
	u, err := url.Parse(pageURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		if verbose {
			log.Printf("[!] cannot parse URL for favicon: %s (%v)\n", pageURL, err)
		}
		return "N/A", 0, ""
	}

	base := u.Scheme + "://" + u.Host
	favURL := base + "/favicon.ico"

	if verbose {
		log.Printf("[*] Fetching favicon: %s\n", favURL)
	}

	client := &http.Client{Timeout: 7 * time.Second}
	req, err := http.NewRequest("GET", favURL, nil)
	if err != nil {
		return "N/A", 0, ""
	}
	req.Header.Set("User-Agent", defaultUA)

	resp, err := client.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		if verbose {
			if err != nil {
				log.Printf("[!] favicon request error: %v\n", err)
			} else {
				log.Printf("[!] favicon status: %d\n", resp.StatusCode)
			}
		}
		return "N/A", 0, ""
	}
	defer resp.Body.Close()

	data, err := io.ReadAll(resp.Body)
	if err != nil || len(data) == 0 {
		if verbose {
			log.Printf("[!] favicon read error or empty body\n")
		}
		return "N/A", 0, ""
	}

	sha := sha1.Sum(data)
	shaStr := hex.EncodeToString(sha[:])
	mmh := murmur3.Sum32(data)
	label := lookupFaviconLabel(mmh)

	if verbose {
		log.Printf("[*] favicon sha1=%s mmh3=%d label=%s\n", shaStr, mmh, label)
	}

	return shaStr, mmh, label
}

func lookupFaviconLabel(hash uint32) string {
	if label, ok := faviconDB[hash]; ok {
		return label
	}
	return ""
}

func unique(input []string) []string {
	set := make(map[string]struct{})
	var out []string
	for _, v := range input {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := set[v]; !ok {
			set[v] = struct{}{}
			out = append(out, v)
		}
	}
	return out
}

func printHuman(info *TechStack) {
	fmt.Println("📡 Scan Result for:", info.URL)
	if info.URL != info.FinalURL && info.FinalURL != "" {
		fmt.Println("   ↳ Final URL:", info.FinalURL)
	}
	fmt.Println(strings.Repeat("─", 60))

	fmt.Printf("🔒 TLS handshake OK: %v", info.SSLValid)
	if info.SSLIssuer != "" {
		fmt.Printf(" (Issuer: %s)", info.SSLIssuer)
	}
	fmt.Println()

	if len(info.HostingGuess) > 0 {
		fmt.Println("🏢 Hosting / Infra Guess:", strings.Join(info.HostingGuess, ", "))
	}
	if len(info.CDNGuess) > 0 {
		fmt.Println("🌐 CDN / WAF Hints:", strings.Join(info.CDNGuess, ", "))
	}

	if len(info.IPs) > 0 {
		fmt.Println("📡 IPs:", strings.Join(info.IPs, ", "))
	}
	if len(info.ReverseDNS) > 0 {
		fmt.Println("🔎 rDNS:", strings.Join(info.ReverseDNS, ", "))
	}
	if info.CNAME != "" && !strings.EqualFold(info.CNAME, info.FinalURL) {
		fmt.Println("🔗 CNAME:", info.CNAME)
	}

	if info.PoweredBy != "" {
		fmt.Println("🧠 Powered-By:", info.PoweredBy)
	}
	if info.XPoweredBy != "" {
		fmt.Println("💡 X-Powered-By:", info.XPoweredBy)
	}

	if len(info.Backend) > 0 {
		fmt.Println("⚙️  Backend Detected:", strings.Join(info.Backend, ", "))
	} else {
		fmt.Println("⚙️  Backend Detected: (not detected)")
	}

	if len(info.Frontend) > 0 {
		fmt.Println("🎨 Frontend Detected:", strings.Join(info.Frontend, ", "))
	} else {
		fmt.Println("🎨 Frontend Detected: (not detected)")
	}

	if len(info.CMS) > 0 {
		fmt.Println("📦 CMS / Platform:", strings.Join(info.CMS, ", "))
	} else {
		fmt.Println("📦 CMS / Platform: (not detected)")
	}

	if len(info.Analytics) > 0 {
		fmt.Println("📈 Analytics / Tags:", strings.Join(info.Analytics, ", "))
	} else {
		fmt.Println("📈 Analytics / Tags: (not detected)")
	}

	if info.FaviconSHA1 != "N/A" {
		fmt.Printf("🖼️ Favicon SHA1: %s\n", info.FaviconSHA1)
		fmt.Printf("   Favicon MMH3: %d", info.FaviconMMH3)
		if info.FaviconLabel != "" {
			fmt.Printf(" (%s)", info.FaviconLabel)
		}
		fmt.Println()
	} else {
		fmt.Println("🖼️ Favicon: not fetched")
	}

	fmt.Println(strings.Repeat("─", 60))
}
