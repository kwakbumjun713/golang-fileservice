package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ─── 설정 ───────────────────────────────────────────────

const (
	maxUploadSize = 50 << 20 // 50MB
	uploadDir     = "./uploads"
	listenAddr    = ":8080"
)

// 허용 확장자 화이트리스트
var allowedExts = map[string]bool{
	".txt": true, ".pdf": true, ".png": true, ".jpg": true,
	".jpeg": true, ".gif": true, ".webp": true, ".svg": true,
	".zip": true, ".gz": true, ".tar": true, ".md": true,
	".csv": true, ".json": true, ".xml": true, ".doc": true,
	".docx": true, ".xls": true, ".xlsx": true, ".pptx": true,
	".mp3": true, ".mp4": true, ".wav": true, ".html": true,
	".css": true, ".js": true, ".go": true, ".py": true,
	".c": true, ".cpp": true, ".h": true, ".rs": true,
}

// 차단 MIME 타입 (실행 파일 계열)
var blockedMIME = map[string]bool{
	"application/x-executable":    true,
	"application/x-mach-binary":   true,
	"application/x-elf":           true,
	"application/x-dosexec":       true,
	"application/x-msdos-program": true,
}

// ─── 파일 메타데이터 ────────────────────────────────────

type FileEntry struct {
	ID        string
	OrigName  string
	StoreName string
	Size      int64
	MIMEType  string
	CreatedAt time.Time
}

type FileStore struct {
	mu    sync.RWMutex
	files map[string]*FileEntry // ID -> FileEntry
}

func NewFileStore() *FileStore {
	return &FileStore{files: make(map[string]*FileEntry)}
}

func (s *FileStore) Add(f *FileEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.files[f.ID] = f
}

func (s *FileStore) Get(id string) (*FileEntry, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	f, ok := s.files[id]
	return f, ok
}

func (s *FileStore) List() []*FileEntry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	list := make([]*FileEntry, 0, len(s.files))
	for _, f := range s.files {
		list = append(list, f)
	}
	return list
}

// ─── 보안 유틸리티 ──────────────────────────────────────

// 랜덤 ID 생성 (16바이트 = 32자 hex)
func generateID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// 경로 순회 공격 방지: 파일명에서 디렉토리 구분자 및 위험 문자 제거
func sanitizeFilename(name string) string {
	// 경로 구분자 제거
	name = filepath.Base(name)
	// ".." 방지
	name = strings.ReplaceAll(name, "..", "")
	// null 바이트 제거
	name = strings.ReplaceAll(name, "\x00", "")
	if name == "" || name == "." {
		name = "unnamed"
	}
	return name
}

// 확장자 화이트리스트 검증
func isAllowedExt(filename string) bool {
	ext := strings.ToLower(filepath.Ext(filename))
	return allowedExts[ext]
}

// MIME 타입 검증 (Content sniffing 기반)
func detectAndValidateMIME(data []byte, filename string) (string, error) {
	// 실제 파일 내용 기반 MIME 감지 (처음 512바이트)
	detected := http.DetectContentType(data)

	// 차단 MIME 확인
	if blockedMIME[detected] {
		return "", fmt.Errorf("blocked MIME type: %s", detected)
	}

	// 확장자 기반 MIME도 확인
	ext := filepath.Ext(filename)
	extMIME := mime.TypeByExtension(ext)
	if extMIME != "" && blockedMIME[extMIME] {
		return "", fmt.Errorf("blocked MIME type by extension: %s", extMIME)
	}

	return detected, nil
}

// 저장 경로가 uploadDir 내부인지 확인 (경로 순회 최종 방어)
func isInsideUploadDir(path string) bool {
	absUpload, _ := filepath.Abs(uploadDir)
	absPath, _ := filepath.Abs(path)
	return strings.HasPrefix(absPath, absUpload+string(os.PathSeparator))
}

// ─── 핸들러 ─────────────────────────────────────────────

var store = NewFileStore()

// GET / — 메인 페이지 (웹 UI)
func indexHandler(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	tmpl := template.Must(template.ParseFiles("templates/index.html"))
	data := struct {
		Files []*FileEntry
	}{
		Files: store.List(),
	}
	tmpl.Execute(w, data)
}

// POST /upload — 파일 업로드 (웹 + curl 양쪽 지원)
func uploadHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// 1. 요청 크기 제한
	r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)
	if err := r.ParseMultipartForm(maxUploadSize); err != nil {
		http.Error(w, fmt.Sprintf("File too large (max %dMB)", maxUploadSize>>20), http.StatusBadRequest)
		return
	}

	file, header, err := r.FormFile("file")
	if err != nil {
		http.Error(w, "No file provided. Use field name 'file'", http.StatusBadRequest)
		return
	}
	defer file.Close()

	// 2. 파일명 보안 처리
	origName := sanitizeFilename(header.Filename)

	// 3. 확장자 화이트리스트 검증
	if !isAllowedExt(origName) {
		http.Error(w, fmt.Sprintf("Extension not allowed: %s", filepath.Ext(origName)), http.StatusBadRequest)
		return
	}

	// 4. 파일 내용 읽기 (MIME 검증용 + 저장)
	data, err := io.ReadAll(file)
	if err != nil {
		http.Error(w, "Failed to read file", http.StatusInternalServerError)
		return
	}

	// 5. MIME 타입 검증 (Content sniffing)
	mimeType, err := detectAndValidateMIME(data, origName)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	// 6. 고유 ID 생성 및 저장 파일명 생성
	id := generateID()
	ext := strings.ToLower(filepath.Ext(origName))
	storeName := id + ext
	savePath := filepath.Join(uploadDir, storeName)

	// 7. 최종 경로 순회 방어
	if !isInsideUploadDir(savePath) {
		http.Error(w, "Invalid file path", http.StatusBadRequest)
		return
	}

	// 8. 파일 저장
	if err := os.WriteFile(savePath, data, 0644); err != nil {
		http.Error(w, "Failed to save file", http.StatusInternalServerError)
		return
	}

	// 9. 메타데이터 저장
	entry := &FileEntry{
		ID:        id,
		OrigName:  origName,
		StoreName: storeName,
		Size:      int64(len(data)),
		MIMEType:  mimeType,
		CreatedAt: time.Now(),
	}
	store.Add(entry)

	shareURL := fmt.Sprintf("/share/%s", id)

	// 10. 응답 (Accept 헤더 기반으로 JSON/HTML 분기)
	accept := r.Header.Get("Accept")
	if strings.Contains(accept, "text/html") || r.Header.Get("User-Agent") != "" && !strings.HasPrefix(r.Header.Get("User-Agent"), "curl") {
		// 브라우저 → 리다이렉트
		http.Redirect(w, r, "/?uploaded="+id, http.StatusSeeOther)
		return
	}

	// curl/API → 텍스트 응답
	w.Header().Set("Content-Type", "text/plain")
	fmt.Fprintf(w, "Upload OK\n")
	fmt.Fprintf(w, "File: %s\n", origName)
	fmt.Fprintf(w, "Size: %d bytes\n", len(data))
	fmt.Fprintf(w, "MIME: %s\n", mimeType)
	fmt.Fprintf(w, "Share: %s%s\n", r.Host, shareURL)
	fmt.Fprintf(w, "Download: %s/download/%s\n", r.Host, id)
}

// GET /share/{id} — 공유 링크 페이지
func shareHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/share/")
	if id == "" {
		http.NotFound(w, r)
		return
	}

	entry, ok := store.Get(id)
	if !ok {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	// curl인 경우 바로 다운로드 정보 반환
	if strings.HasPrefix(r.Header.Get("User-Agent"), "curl") {
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprintf(w, "File: %s\n", entry.OrigName)
		fmt.Fprintf(w, "Size: %d bytes\n", entry.Size)
		fmt.Fprintf(w, "MIME: %s\n", entry.MIMEType)
		fmt.Fprintf(w, "Uploaded: %s\n", entry.CreatedAt.Format("2006-01-02 15:04:05"))
		fmt.Fprintf(w, "Download: /download/%s\n", entry.ID)
		return
	}

	tmpl := template.Must(template.ParseFiles("templates/share.html"))
	tmpl.Execute(w, entry)
}

// GET /download/{id} — 파일 다운로드
func downloadHandler(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/download/")
	if id == "" {
		http.NotFound(w, r)
		return
	}

	entry, ok := store.Get(id)
	if !ok {
		http.Error(w, "File not found", http.StatusNotFound)
		return
	}

	filePath := filepath.Join(uploadDir, entry.StoreName)

	// 경로 순회 최종 방어
	if !isInsideUploadDir(filePath) {
		http.Error(w, "Invalid path", http.StatusForbidden)
		return
	}

	// 보안 헤더
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, entry.OrigName))
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	http.ServeFile(w, r, filePath)
}

// ─── 메인 ───────────────────────────────────────────────

func main() {
	// uploads 디렉토리 생성
	if err := os.MkdirAll(uploadDir, 0755); err != nil {
		log.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", indexHandler)
	mux.HandleFunc("/upload", uploadHandler)
	mux.HandleFunc("/share/", shareHandler)
	mux.HandleFunc("/download/", downloadHandler)
	mux.Handle("/static/", http.StripPrefix("/static/", http.FileServer(http.Dir("static"))))

	// 보안 미들웨어 래핑
	handler := securityHeaders(mux)

	log.Printf("Server starting on %s", listenAddr)
	log.Printf("Web UI: http://localhost%s", listenAddr)
	log.Printf("curl upload: curl -F 'file=@yourfile.txt' http://localhost%s/upload", listenAddr)
	log.Fatal(http.ListenAndServe(listenAddr, handler))
}

// 보안 헤더 미들웨어
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("X-XSS-Protection", "1; mode=block")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
	})
}
