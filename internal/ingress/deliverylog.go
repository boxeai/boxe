package ingress

import (
	"encoding/json"
	"log/slog"
	"regexp"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// DeliveryLog turns the records Envoy's delivery leg appends to a file into
// the allow events of stage ingress, so that each carries the node's
// delivery_id (boxe-delivery-id on the CONNECT response) and the two
// decisions of one forwarded request join on it (decision-event.md).
//
// The ext_proc renders the allow event when it decides and hands it to
// Envoy as dynamic metadata; Envoy carries it, as filter state, to the
// internal listener whose tcp_proxy opens the CONNECT, and writes it in that
// tcp_proxy's access log with the CONNECT's response headers. The file is
// on the pod's emptyDir, so an allow decided just before boxe-ingress-extproc
// restarts still gets its event (internal/logfollow).
//
// Records (deploy/charts/boxe/envoy/boxe-ingress/envoy.yaml):
//
//	src "delivery"   the delivery leg's tcp_proxy: when the CONNECT is
//	                 answered 200 (type TcpUpstreamConnected) and at the end
//	                 (TcpConnectionEnd); the event is written from the first,
//	                 or from the end record if the CONNECT never got a 200
//	src "extproc_unavailable"
//	                 Envoy refused a request because it could not reach the
//	                 ext_proc and wrote the event on its stdout (counted here)
type DeliveryLog struct {
	Events  *Events
	Log     *slog.Logger
	Records *prometheus.CounterVec
}

// NewDeliveryLogLag registers boxe_ingress_delivery_log_lag_bytes with reg.
func NewDeliveryLogLag(reg prometheus.Registerer) prometheus.Gauge {
	g := prometheus.NewGauge(prometheus.GaugeOpts{Name: "boxe_ingress_delivery_log_lag_bytes",
		Help: "Bytes of Envoy's delivery log not yet turned into decision events."})
	reg.MustRegister(g)
	return g
}

// NewDeliveryLogRecords registers the records counter with reg.
func NewDeliveryLogRecords(reg prometheus.Registerer) *prometheus.CounterVec {
	c := prometheus.NewCounterVec(prometheus.CounterOpts{
		Name: "boxe_ingress_delivery_records_total",
		Help: "Records of Envoy's delivery log read by boxe-ingress-extproc, by result: event (an allow event written or suppressed), counted (Envoy wrote the event), ignored, malformed.",
	}, []string{"result"})
	reg.MustRegister(c)
	return c
}

func (l *DeliveryLog) count(result string) {
	if l.Records != nil {
		l.Records.WithLabelValues(result).Inc()
	}
}

type tunnelHeader struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type deliveryRecord struct {
	Src      string `json:"src"`
	Type     string `json:"type"`
	Event    string `json:"event"`
	Upstream string `json:"upstream"`
	Response *struct {
		Headers []tunnelHeader `json:"headers"`
	} `json:"response"`
}

var deliveryIDPattern = regexp.MustCompile(`^d-[0-9a-f]{16}$`)

// Line handles one record.
func (l *DeliveryLog) Line(b []byte) {
	var r deliveryRecord
	if err := json.Unmarshal(b, &r); err != nil {
		l.count("malformed")
		l.warn("unreadable delivery record", "err", err)
		return
	}
	switch r.Src {
	case "extproc_unavailable":
		l.Events.Count(ReasonExtprocUnavailable)
		l.count("counted")
		return
	case "delivery":
	default:
		l.count("malformed")
		l.warn("unexpected delivery record", "src", r.Src)
		return
	}
	status, id := 0, ""
	if r.Response != nil {
		for _, h := range r.Response.Headers {
			switch h.Key {
			case ":status":
				status, _ = strconv.Atoi(h.Value)
			case "boxe-delivery-id":
				if deliveryIDPattern.MatchString(h.Value) {
					id = h.Value
				}
			}
		}
	}
	switch {
	case r.Type == "TcpUpstreamConnected":
	case r.Type == "TcpConnectionEnd" && status != 200:
		// Refused by the node, or the node never answered.
	default:
		l.count("ignored")
		return
	}
	var ev Event
	if err := json.Unmarshal([]byte(r.Event), &ev); err != nil || ev.Stage != Stage || ev.Component != Component ||
		ev.Decision != "allow" || ev.Reason != ReasonRuleMatched {
		l.count("malformed")
		l.warn("delivery record without its allow event", "type", r.Type)
		return
	}
	ev.DeliveryID, ev.DeliveryStatus = id, status
	l.Events.Emit(&ev)
	l.count("event")
}

func (l *DeliveryLog) warn(msg string, args ...any) {
	if l.Log != nil {
		l.Log.Warn(msg, args...)
	}
}
