package executor

import (
	"bytes"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v7/internal/registry"
	_ "github.com/router-for-me/CLIProxyAPI/v7/internal/translator"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers/claude"
	"github.com/router-for-me/CLIProxyAPI/v7/sdk/api/handlers/openai"
	coreauth "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/auth"
	coreexecutor "github.com/router-for-me/CLIProxyAPI/v7/sdk/cliproxy/executor"
	sdkconfig "github.com/router-for-me/CLIProxyAPI/v7/sdk/config"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v7/sdk/translator"
	"github.com/tidwall/gjson"
)

type kiroTestTransport func(*http.Request) (*http.Response, error)

func (f kiroTestTransport) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func kiroTestFrame(event, payload string) []byte {
	var headers bytes.Buffer
	for _, header := range [][2]string{{":message-type", "event"}, {":event-type", event}} {
		headers.WriteByte(byte(len(header[0])))
		headers.WriteString(header[0])
		headers.WriteByte(7)
		_ = binary.Write(&headers, binary.BigEndian, uint16(len(header[1])))
		headers.WriteString(header[1])
	}
	frame := make([]byte, 12, 16+headers.Len()+len(payload))
	binary.BigEndian.PutUint32(frame[:4], uint32(16+headers.Len()+len(payload)))
	binary.BigEndian.PutUint32(frame[4:8], uint32(headers.Len()))
	binary.BigEndian.PutUint32(frame[8:12], crc32.ChecksumIEEE(frame[:8]))
	frame = append(frame, headers.Bytes()...)
	frame = append(frame, payload...)
	return binary.BigEndian.AppendUint32(frame, crc32.ChecksumIEEE(frame))
}

func kiroTestOutput() []byte {
	var stream bytes.Buffer
	stream.Write(kiroTestFrame("reasoningContentEvent", `{"text":"Inspect the file."}`))
	stream.Write(kiroTestFrame("assistantResponseEvent", `{"content":"Hello from Kiro","usage":{"inputTokens":12,"outputTokens":4}}`))
	stream.Write(kiroTestFrame("toolUseEvent", `{"toolUseId":"call_read","name":"read_file","input":"{\"path\":\"main.go\"}","stop":true}`))
	stream.Write(kiroTestFrame("meteringEvent", `{"usage":0.25}`))
	return stream.Bytes()
}

func kiroTestAuth() *coreauth.Auth {
	return &coreauth.Auth{
		ID: "kiro-api-test", Provider: "kiro", Status: coreauth.StatusActive,
		Metadata: map[string]any{
			"access_token": "test-kiro-token", "auth_method": "social",
			"profile_arn": "arn:aws:codewhisperer:us-east-1:123:profile/test",
			"region":      "us-east-1", "expires_at": time.Now().Add(time.Hour).Unix(),
		},
	}
}

// Exercise the public handlers, account selection, Kiro payload, and binary stream conversion.
func TestKiroAPIRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	const model = "claude-sonnet-4.6"
	account := kiroTestAuth()
	manager := coreauth.NewManager(nil, nil, nil)
	if _, err := manager.Register(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	modelRegistry := registry.GetGlobalRegistry()
	modelRegistry.RegisterClient(account.ID, "kiro", []*registry.ModelInfo{{ID: model, Object: "model", OwnedBy: "aws-kiro", Type: "kiro"}})
	t.Cleanup(func() { modelRegistry.UnregisterClient(account.ID) })

	var upstreamPayload []byte
	exec := NewKiroExecutor(&config.Config{})
	exec.httpClient = &http.Client{Transport: kiroTestTransport(func(req *http.Request) (*http.Response, error) {
		if req.Header.Get("Authorization") != "Bearer test-kiro-token" {
			t.Errorf("Kiro credential was not attached")
		}
		var errRead error
		upstreamPayload, errRead = io.ReadAll(req.Body)
		if errRead != nil {
			return nil, errRead
		}
		if got := gjson.GetBytes(upstreamPayload, "conversationState.currentMessage.userInputMessage.modelId").String(); got != model {
			t.Errorf("upstream model = %q, want %q", got, model)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/vnd.amazon.eventstream"}}, Body: io.NopCloser(bytes.NewReader(kiroTestOutput()))}, nil
	})}
	manager.RegisterExecutor(exec)
	base := handlers.NewBaseAPIHandlers(&sdkconfig.SDKConfig{}, manager)
	router := gin.New()
	chat := openai.NewOpenAIAPIHandler(base)
	responses := openai.NewOpenAIResponsesAPIHandler(base)
	messages := claude.NewClaudeCodeAPIHandler(base)
	router.GET("/v1/models", chat.OpenAIModels)
	router.POST("/v1/chat/completions", chat.ChatCompletions)
	router.POST("/v1/responses", responses.Responses)
	router.POST("/v1/messages", messages.ClaudeMessages)

	tests := []struct {
		name, path, body, resultPath, want string
	}{
		{"chat", "/v1/chat/completions", `{"model":"kiro/claude-sonnet-4.6","messages":[{"role":"user","content":"hello"}]}`, "choices.0.message.content", "Hello from Kiro"},
		{"claude", "/v1/messages", `{"model":"kiro/claude-sonnet-4.6","max_tokens":128,"messages":[{"role":"user","content":"hello"}]}`, `content.#(type=="text").text`, "Hello from Kiro"},
		{"responses", "/v1/responses", `{"model":"kiro/claude-sonnet-4.6","instructions":"Be concise.","input":"hello","store":false}`, `output.#(type=="message").content.0.text`, "Hello from Kiro"},
		{"chat-stream", "/v1/chat/completions", `{"model":"kiro/claude-sonnet-4.6","messages":[{"role":"user","content":"hello"}],"stream":true}`, "", "chat.completion.chunk"},
		{"claude-stream", "/v1/messages", `{"model":"kiro/claude-sonnet-4.6","max_tokens":128,"messages":[{"role":"user","content":"hello"}],"stream":true}`, "", "event: message_stop"},
		{"responses-stream", "/v1/responses", `{"model":"kiro/claude-sonnet-4.6","instructions":"Be concise.","input":"hello","stream":true,"store":false}`, "", "event: response.completed"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			upstreamPayload = nil
			recorder := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, tc.path, strings.NewReader(tc.body))
			req.Header.Set("Content-Type", "application/json")
			router.ServeHTTP(recorder, req)
			if recorder.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", recorder.Code, recorder.Body.String())
			}
			if !strings.Contains(string(upstreamPayload), "hello") {
				t.Fatalf("prompt was lost in Kiro translation: %s", upstreamPayload)
			}
			body := recorder.Body.Bytes()
			if tc.resultPath != "" {
				if got := gjson.GetBytes(body, tc.resultPath).String(); got != tc.want {
					t.Fatalf("result = %q, want %q; %s", got, tc.want, body)
				}
			} else if !strings.Contains(string(body), tc.want) {
				t.Fatalf("missing %q: %s", tc.want, body)
			}
			if strings.HasPrefix(tc.name, "responses") {
				if !strings.Contains(string(upstreamPayload), "Be concise.") {
					t.Fatalf("Responses instructions were lost: %s", upstreamPayload)
				}
				response := gjson.ParseBytes(body)
				if tc.name == "responses-stream" {
					response = kiroCompletedResponse(t, body)
				}
				if got := response.Get(`output.#(type=="function_call").name`).String(); got != "read_file" {
					t.Fatalf("tool call = %q, want read_file; %s", got, body)
				}
				if response.Get("usage.input_tokens").Int() != 12 || response.Get("usage.output_tokens").Int() != 4 {
					t.Fatalf("token usage was lost: %s", response.Raw)
				}
			}
		})
	}

	recorder := httptest.NewRecorder()
	router.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/v1/models", nil))
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), model) {
		t.Fatalf("Kiro model missing from /v1/models: %s", recorder.Body.String())
	}
}

func kiroCompletedResponse(t *testing.T, body []byte) gjson.Result {
	t.Helper()
	var completed gjson.Result
	count := 0
	for _, line := range bytes.Split(body, []byte("\n")) {
		if !bytes.HasPrefix(line, []byte("data:")) {
			continue
		}
		event := gjson.ParseBytes(bytes.TrimSpace(line[len("data:"):]))
		if event.Get("type").String() == "response.completed" {
			completed = event.Get("response")
			count++
		}
	}
	if count != 1 {
		t.Fatalf("completed event count = %d, want 1: %s", count, body)
	}
	return completed
}

func TestKiroResponsesToolResultAndCustomTool(t *testing.T) {
	exec := NewKiroExecutor(&config.Config{})
	var requestPayload []byte
	stream := kiroTestFrame("toolUseEvent", `{"toolUseId":"call_patch","name":"apply_patch","input":"{\"input\":\"*** Begin Patch\\n*** End Patch\"}","stop":true}`)
	exec.httpClient = &http.Client{Transport: kiroTestTransport(func(req *http.Request) (*http.Response, error) {
		requestPayload, _ = io.ReadAll(req.Body)
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(bytes.NewReader(stream))}, nil
	})}
	input := []byte(`{"model":"kiro/claude-sonnet-4.6","input":[{"role":"user","content":"fix the file"},{"type":"function_call","call_id":"call_read","name":"read_file","arguments":"{\"path\":\"main.go\"}"},{"type":"function_call_output","call_id":"call_read","output":"package main"}],"tools":[{"type":"custom","name":"apply_patch","description":"Apply a patch","format":{"type":"text"}}]}`)
	opts := coreexecutor.Options{SourceFormat: sdktranslator.FormatOpenAIResponse, OriginalRequest: input}
	resp, err := exec.Execute(context.Background(), kiroTestAuth(), coreexecutor.Request{Model: "claude-sonnet-4.6", Payload: input}, opts)
	if err != nil {
		t.Fatal(err)
	}
	ctx := gjson.GetBytes(requestPayload, "conversationState.currentMessage.userInputMessage.userInputMessageContext")
	if ctx.Get("toolResults.0.toolUseId").String() != "call_read" || ctx.Get("toolResults.0.content.0.text").String() != "package main" {
		t.Fatalf("tool result was lost: %s", requestPayload)
	}
	item := gjson.GetBytes(resp.Payload, `output.#(type=="custom_tool_call")`)
	if item.Get("name").String() != "apply_patch" || item.Get("input").String() != "*** Begin Patch\n*** End Patch" {
		t.Fatalf("custom tool response was lost: %s", resp.Payload)
	}
	res, err := exec.ExecuteStream(context.Background(), kiroTestAuth(), coreexecutor.Request{Model: "claude-sonnet-4.6", Payload: input}, opts)
	if err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	for chunk := range res.Chunks {
		if chunk.Err != nil {
			t.Fatal(chunk.Err)
		}
		output.Write(chunk.Payload)
	}
	completed := kiroCompletedResponse(t, output.Bytes())
	if got := completed.Get(`output.#(type=="custom_tool_call").input`).String(); got != "*** Begin Patch\n*** End Patch" {
		t.Fatalf("streamed custom tool input = %q", got)
	}
}

func TestKiroEmptyStreamFails(t *testing.T) {
	exec := NewKiroExecutor(&config.Config{})
	exec.httpClient = &http.Client{Transport: kiroTestTransport(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(""))}, nil
	})}
	req := coreexecutor.Request{Model: "claude-sonnet-4.6", Payload: []byte(`{"messages":[{"role":"user","content":"hello"}]}`)}
	if _, err := exec.Execute(context.Background(), kiroTestAuth(), req, coreexecutor.Options{}); err == nil {
		t.Fatal("empty Kiro output must return an error")
	}
	res, err := exec.ExecuteStream(context.Background(), kiroTestAuth(), req, coreexecutor.Options{})
	if err != nil {
		t.Fatal(err)
	}
	var sawError bool
	for chunk := range res.Chunks {
		sawError = sawError || chunk.Err != nil
		if len(chunk.Payload) > 0 {
			t.Fatalf("empty Kiro stream emitted successful output: %s", chunk.Payload)
		}
	}
	if !sawError {
		t.Fatal("empty Kiro stream must emit an error")
	}
}
