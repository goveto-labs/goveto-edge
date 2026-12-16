package edgeprotocol

import (
	"context"
	"encoding/json"
	"strconv"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/status"
)

const (
	TaskApplySiteConfig = "APPLY_SITE_CONFIG"
	TaskPurgeSite       = "PURGE_SITE"
	TaskNodeCacheConfig = "NODE_CACHE_CONFIG"
	TaskSyncGeoIP       = "SYNC_GEOIP_DATABASE"
)

type GeoIPStatus struct {
	SHA256     string `json:"sha256,omitempty"`
	Size       int64  `json:"size,omitempty"`
	BuildEpoch uint64 `json:"build_epoch,omitempty"`
}

type GeoIPSyncPayload = GeoIPStatus

type GeoIPDownloadRequest struct {
	NodeID string `json:"node_id"`
	SHA256 string `json:"sha256"`
}

type GeoIPChunk struct {
	Offset int64  `json:"offset"`
	Data   []byte `json:"data"`
}

// RedisStatus reports the reachability of the node's distributed state
// backend (EDGE_AGENT_REDIS_URL). It is a pointer in hello/heartbeat so the
// control plane can tell "agent does not report yet" (nil) apart from
// "backend unavailable" (Available=false).
type RedisStatus struct {
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
}

type AgentHello struct {
	NodeID       string            `json:"node_id"`
	AgentVersion string            `json:"agent_version,omitempty"`
	CacheConfig  NodeCacheConfig   `json:"cache_config"`
	SiteVersions map[string]uint64 `json:"site_versions,omitempty"`
	GeoIP        GeoIPStatus       `json:"geoip"`
	Redis        *RedisStatus      `json:"redis,omitempty"`
}

type AgentHeartbeat struct {
	CacheConfig  NodeCacheConfig   `json:"cache_config"`
	SiteVersions map[string]uint64 `json:"site_versions,omitempty"`
	QueueBytes   uint64            `json:"queue_bytes,omitempty"`
	QueueRecords uint64            `json:"queue_records,omitempty"`
	DroppedLogs  uint64            `json:"dropped_logs,omitempty"`
	GeoIP        GeoIPStatus       `json:"geoip"`
	Redis        *RedisStatus      `json:"redis,omitempty"`
}

type AgentTask struct {
	ID      string          `json:"id"`
	Kind    string          `json:"kind"`
	Payload json.RawMessage `json:"payload"`
}

type AgentTaskResult struct {
	TaskID  string          `json:"task_id"`
	Success bool            `json:"success"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   string          `json:"error,omitempty"`
}

type AgentLogBatch struct {
	FirstID uint64      `json:"first_id,omitempty"`
	Through uint64      `json:"through"`
	Bytes   uint64      `json:"bytes,omitempty"`
	Records []LogRecord `json:"records"`
}

type AgentLogAck struct {
	Through      uint64 `json:"through,omitempty"`
	Accepted     bool   `json:"accepted"`
	RetryAfterMS int    `json:"retry_after_ms,omitempty"`
	Error        string `json:"error,omitempty"`
}

type CredentialRequest struct {
	CSRPEM string `json:"csr_pem"`
}

type CredentialUpdate struct {
	CertificatePEM string `json:"certificate_pem"`
	NotAfter       string `json:"not_after"`
}

type ClientMessage struct {
	Hello             *AgentHello        `json:"hello,omitempty"`
	Heartbeat         *AgentHeartbeat    `json:"heartbeat,omitempty"`
	TaskResult        *AgentTaskResult   `json:"task_result,omitempty"`
	Logs              *AgentLogBatch     `json:"logs,omitempty"`
	CredentialRequest *CredentialRequest `json:"credential_request,omitempty"`
}

type ServerWelcome struct {
	HeartbeatSeconds   int `json:"heartbeat_seconds"`
	MaxInflightTasks   int `json:"max_inflight_tasks"`
	RotateBeforeHours  int `json:"rotate_before_hours"`
	MaxLogBatchRecords int `json:"max_log_batch_records,omitempty"`
	MaxLogBatchBytes   int `json:"max_log_batch_bytes,omitempty"`
}

type ServerMessage struct {
	Welcome          *ServerWelcome    `json:"welcome,omitempty"`
	Task             *AgentTask        `json:"task,omitempty"`
	LogsAck          *AgentLogAck      `json:"logs_ack,omitempty"`
	RotateCredential bool              `json:"rotate_credential,omitempty"`
	Credential       *CredentialUpdate `json:"credential,omitempty"`
	DisconnectReason string            `json:"disconnect_reason,omitempty"`
}

// JSONCodec is used intentionally: the management protocol is private, versioned
// as a whole, and avoids requiring protoc in edge-agent build environments.
type JSONCodec struct{}

func (JSONCodec) Name() string { return "json" }
func (JSONCodec) Marshal(value any) ([]byte, error) {
	if msg, ok := value.(*ClientMessage); ok && msg != nil &&
		msg.Logs != nil && msg.Hello == nil && msg.Heartbeat == nil && msg.TaskResult == nil && msg.CredentialRequest == nil {
		if encoded, ok := marshalLogBatchMessage(msg.Logs); ok {
			return encoded, nil
		}
	}
	return json.Marshal(value)
}
func (JSONCodec) Unmarshal(data []byte, value any) error { return json.Unmarshal(data, value) }

// marshalLogBatchMessage encodes a ClientMessage carrying only AgentLogBatch
// directly without re-running encoding/json's appendCompact pass
// over every already-compact JSON access-log payload.
func marshalLogBatchMessage(batch *AgentLogBatch) ([]byte, bool) {
	if batch == nil {
		return nil, false
	}
	est := 96 + len(batch.Records)*144
	for i := range batch.Records {
		p := batch.Records[i].Payload
		if len(p) < 2 || p[0] != '{' || p[len(p)-1] != '}' || !json.Valid(p) {
			return nil, false
		}
		if !isSimpleJSONString(batch.Records[i].Type) || !isSimpleJSONString(batch.Records[i].SiteID) {
			return nil, false
		}
		est += len(p) + len(batch.Records[i].Type) + len(batch.Records[i].SiteID)
	}
	buf := make([]byte, 0, est)
	buf = append(buf, `{"logs":{`...)
	comma := false
	if batch.FirstID != 0 {
		buf = append(buf, `"first_id":`...)
		buf = strconv.AppendUint(buf, batch.FirstID, 10)
		comma = true
	}
	if comma {
		buf = append(buf, ',')
	}
	buf = append(buf, `"through":`...)
	buf = strconv.AppendUint(buf, batch.Through, 10)
	if batch.Bytes != 0 {
		buf = append(buf, `,"bytes":`...)
		buf = strconv.AppendUint(buf, batch.Bytes, 10)
	}
	buf = append(buf, `,"records":`...)
	if batch.Records == nil {
		buf = append(buf, "null}}"...)
		return buf, true
	}
	buf = append(buf, '[')
	for i := range batch.Records {
		if i > 0 {
			buf = append(buf, ',')
		}
		rec := &batch.Records[i]
		buf = append(buf, `{"id":`...)
		buf = strconv.AppendUint(buf, rec.ID, 10)
		buf = append(buf, `,"type":"`...)
		buf = append(buf, rec.Type...)
		buf = append(buf, '"')
		if rec.SiteID != "" {
			buf = append(buf, `,"site_id":"`...)
			buf = append(buf, rec.SiteID...)
			buf = append(buf, '"')
		}
		if rec.ConfigVersion != 0 {
			buf = append(buf, `,"config_version":`...)
			buf = strconv.AppendUint(buf, rec.ConfigVersion, 10)
		}
		buf = append(buf, `,"created_at":"`...)
		var err error
		buf, err = rec.CreatedAt.AppendText(buf)
		if err != nil {
			return nil, false
		}
		buf = append(buf, `","payload":`...)
		buf = append(buf, rec.Payload...)
		buf = append(buf, '}')
	}
	buf = append(buf, "]}}"...)
	return buf, true
}

func isSimpleJSONString(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 0x20 || c >= 0x80 || c == '"' || c == '\\' || c == '<' || c == '>' || c == '&' {
			return false
		}
	}
	return true
}

func init() { encoding.RegisterCodec(JSONCodec{}) }

type ManagementClient interface {
	Connect(ctx context.Context, opts ...grpc.CallOption) (ManagementConnectClient, error)
	DownloadGeoIP(ctx context.Context, request *GeoIPDownloadRequest, opts ...grpc.CallOption) (ManagementDownloadGeoIPClient, error)
}

func (c *managementClient) DownloadGeoIP(ctx context.Context, request *GeoIPDownloadRequest, opts ...grpc.CallOption) (ManagementDownloadGeoIPClient, error) {
	stream, err := c.connection.NewStream(ctx, &ManagementServiceDesc.Streams[1], "/goveto.edge.Management/DownloadGeoIP", opts...)
	if err != nil {
		return nil, err
	}
	if err := stream.SendMsg(request); err != nil {
		return nil, err
	}
	if err := stream.CloseSend(); err != nil {
		return nil, err
	}
	return &managementDownloadGeoIPClient{ClientStream: stream}, nil
}

type ManagementDownloadGeoIPClient interface {
	Recv() (*GeoIPChunk, error)
	grpc.ClientStream
}
type managementDownloadGeoIPClient struct{ grpc.ClientStream }

func (c *managementDownloadGeoIPClient) Recv() (*GeoIPChunk, error) {
	chunk := new(GeoIPChunk)
	if err := c.RecvMsg(chunk); err != nil {
		return nil, err
	}
	return chunk, nil
}

type managementClient struct{ connection grpc.ClientConnInterface }

func NewManagementClient(connection grpc.ClientConnInterface) ManagementClient {
	return &managementClient{connection: connection}
}

func (c *managementClient) Connect(ctx context.Context, opts ...grpc.CallOption) (ManagementConnectClient, error) {
	stream, err := c.connection.NewStream(ctx, &ManagementServiceDesc.Streams[0], "/goveto.edge.Management/Connect", opts...)
	if err != nil {
		return nil, err
	}
	return &managementConnectClient{ClientStream: stream}, nil
}

type ManagementConnectClient interface {
	Send(*ClientMessage) error
	Recv() (*ServerMessage, error)
	grpc.ClientStream
}

type managementConnectClient struct{ grpc.ClientStream }

func (c *managementConnectClient) Send(message *ClientMessage) error { return c.SendMsg(message) }
func (c *managementConnectClient) Recv() (*ServerMessage, error) {
	message := new(ServerMessage)
	if err := c.RecvMsg(message); err != nil {
		return nil, err
	}
	return message, nil
}

type ManagementServer interface {
	Connect(ManagementConnectServer) error
}

type ManagementGeoIPServer interface {
	DownloadGeoIP(*GeoIPDownloadRequest, ManagementDownloadGeoIPServer) error
}

type ManagementDownloadGeoIPServer interface {
	Send(*GeoIPChunk) error
	grpc.ServerStream
}
type managementDownloadGeoIPServer struct{ grpc.ServerStream }

func (s *managementDownloadGeoIPServer) Send(chunk *GeoIPChunk) error { return s.SendMsg(chunk) }

type ManagementConnectServer interface {
	Send(*ServerMessage) error
	Recv() (*ClientMessage, error)
	grpc.ServerStream
}

type managementConnectServer struct{ grpc.ServerStream }

func (s *managementConnectServer) Send(message *ServerMessage) error { return s.SendMsg(message) }
func (s *managementConnectServer) Recv() (*ClientMessage, error) {
	message := new(ClientMessage)
	if err := s.RecvMsg(message); err != nil {
		return nil, err
	}
	return message, nil
}

func RegisterManagementServer(server grpc.ServiceRegistrar, implementation ManagementServer) {
	server.RegisterService(&ManagementServiceDesc, implementation)
}

func managementConnectHandler(server any, stream grpc.ServerStream) error {
	return server.(ManagementServer).Connect(&managementConnectServer{ServerStream: stream})
}

func managementDownloadGeoIPHandler(server any, stream grpc.ServerStream) error {
	request := new(GeoIPDownloadRequest)
	if err := stream.RecvMsg(request); err != nil {
		return err
	}
	downloader, ok := server.(ManagementGeoIPServer)
	if !ok {
		return status.Error(codes.Unimplemented, "GeoIP download is not supported")
	}
	return downloader.DownloadGeoIP(request, &managementDownloadGeoIPServer{ServerStream: stream})
}

var ManagementServiceDesc = grpc.ServiceDesc{
	ServiceName: "goveto.edge.Management",
	HandlerType: (*ManagementServer)(nil),
	Streams: []grpc.StreamDesc{{
		StreamName:    "Connect",
		Handler:       managementConnectHandler,
		ServerStreams: true,
		ClientStreams: true,
	}, {
		StreamName: "DownloadGeoIP", Handler: managementDownloadGeoIPHandler, ServerStreams: true,
	}},
}
