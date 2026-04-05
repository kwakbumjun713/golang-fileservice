# Go FileShare

Golang 기반 파일 업로드 & 공유 웹 서비스

## 기능

- 웹 UI / curl 양쪽 파일 업로드 지원
- 파일별 고유 공유 링크 생성
- 보안: MIME 검증, 확장자 화이트리스트, 경로 순회 방지

## 실행

```bash
go build -o fileshare . && ./fileshare
# → http://localhost:8080
```

## curl 사용법

```bash
# 업로드
curl -F 'file=@myfile.txt' http://localhost:8080/upload

# 다운로드
curl -OJ http://localhost:8080/download/{id}
```

## Docker

```bash
docker build -t go-fileshare . && docker run -p 8080:8080 go-fileshare
```
