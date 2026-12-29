package controller

import (
	"net/http"
	"sync"

	"github.com/bitnami/sealed-secrets/pkg/apis/sealedsecrets/v1alpha1"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/collectors"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
)

// Define Prometheus Exporter namespace (prefix) for all metric names.
const metricNamespace string = "sealed_secrets_controller"

// metricsOmitSecretLabels controls whether ObserveCondition and
// UnregisterCondition emit per-SealedSecret labels on condition_info.
// When true the gauge is not updated at all, so the metrics endpoint
// no longer exposes an inventory of SealedSecret namespaces and names
// to anyone who can reach :8081.
var metricsOmitSecretLabels bool

// SetMetricsOmitSecretLabels wires the controller flag into the metrics
// package. Called once from controller.Main before registerMetrics.
func SetMetricsOmitSecretLabels(b bool) { metricsOmitSecretLabels = b }

const (
	labelNamespace = "namespace"
	labelName      = "name"
	labelCondition = "condition"
	labelInstance  = "ss_app_kubernetes_io_instance"
)

var conditionStatusToGaugeValue = map[v1.ConditionStatus]float64{
	v1.ConditionFalse:   -1,
	v1.ConditionUnknown: 0,
	v1.ConditionTrue:    1,
}

// observedInstances maps the types.NamespacedName of a SealedSecret to the instance label of its
// condition_info series, so that they can be removed when the label changes.
var observedInstances sync.Map

// Define Prometheus metrics to expose.
var (
	buildInfo prometheus.Gauge
	// TODO: rename metric, change increment logic, or accept behaviour
	// when a SealedSecret is deleted the unseal() function is called which is
	// not technically an 'unseal request'.
	unsealRequestsTotal = prometheus.NewCounter(
		prometheus.CounterOpts{
			Namespace: metricNamespace,
			Name:      "unseal_requests_total",
			Help:      "Total number of sealed secret unseal requests",
		},
	)
	unsealErrorsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: metricNamespace,
			Name:      "unseal_errors_total",
			Help:      "Total number of sealed secret unseal errors by reason",
		},
		[]string{"reason", "namespace"},
	)

	conditionInfo = prometheus.NewGaugeVec(
		prometheus.GaugeOpts{
			Namespace: metricNamespace,
			Name:      "condition_info",
			Help:      "Current SealedSecret condition status. Values are -1 (false), 0 (unknown or absent), 1 (true)",
		},
		[]string{labelNamespace, labelName, labelCondition, labelInstance},
	)

	httpRequestsTotal = prometheus.NewCounterVec(
		prometheus.CounterOpts{
			Namespace: metricNamespace,
			Name:      "http_requests_total",
			Help:      "A counter for requests to the wrapped handler.",
		},
		[]string{"path", "code", "method"},
	)

	httpRequestDurationSeconds = prometheus.NewHistogramVec(
		prometheus.HistogramOpts{
			Namespace: metricNamespace,
			Name:      "http_request_duration_seconds",
			Help:      "A histogram of latencies for requests.",
			Buckets:   prometheus.DefBuckets,
		},
		[]string{"path", "method"},
	)
)

func registerMetrics(version string) {
	buildInfo = prometheus.NewGauge(
		prometheus.GaugeOpts{
			Namespace:   metricNamespace,
			Name:        "build_info",
			Help:        "Build information.",
			ConstLabels: prometheus.Labels{"revision": version},
		},
	)
	// Register metrics with Prometheus
	prometheus.MustRegister(buildInfo)
	prometheus.MustRegister(collectors.NewBuildInfoCollector())
	prometheus.MustRegister(unsealRequestsTotal)
	prometheus.MustRegister(unsealErrorsTotal)
	prometheus.MustRegister(conditionInfo)
	prometheus.MustRegister(httpRequestsTotal)
	prometheus.MustRegister(httpRequestDurationSeconds)
}

// ObserveCondition sets a `condition_info` Gauge according to a SealedSecret status.
func ObserveCondition(ssecret *v1alpha1.SealedSecret) {
	if metricsOmitSecretLabels {
		return
	}
	if ssecret.Status == nil {
		return
	}
	instance := ssecret.Labels["app.kubernetes.io/instance"]
	previous, loaded := observedInstances.Swap(types.NamespacedName{Namespace: ssecret.Namespace, Name: ssecret.Name}, instance)
	if loaded && previous != instance {
		deleteConditionSeries(ssecret.Namespace, ssecret.Name)
	}
	for _, condition := range ssecret.Status.Conditions {
		conditionInfo.With(prometheus.Labels{
			labelNamespace: ssecret.Namespace,
			labelName:      ssecret.Name,
			labelCondition: string(condition.Type),
			labelInstance:  instance,
		}).Set(conditionStatusToGaugeValue[condition.Status])
	}
}

// UnregisterCondition unregisters Gauges associated to a SealedSecret conditions.
func UnregisterCondition(namespace, name string) {
	if _, loaded := observedInstances.LoadAndDelete(types.NamespacedName{Namespace: namespace, Name: name}); loaded {
		deleteConditionSeries(namespace, name)
	}
}

func deleteConditionSeries(namespace, name string) {
	conditionInfo.DeletePartialMatch(prometheus.Labels{labelNamespace: namespace, labelName: name})
}

// Instrument HTTP handler.
func Instrument(path string, h http.Handler) http.Handler {
	return promhttp.InstrumentHandlerDuration(httpRequestDurationSeconds.MustCurryWith(prometheus.Labels{"path": path}),
		promhttp.InstrumentHandlerCounter(httpRequestsTotal.MustCurryWith(prometheus.Labels{"path": path}), h))
}
