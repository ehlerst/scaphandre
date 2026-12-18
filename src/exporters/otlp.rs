//! # OtlpExporter
//!
//! `OtlpExporter` pushes metrics to an OpenTelemetry collector via OTLP/gRPC.

use super::utils::get_hostname;
use crate::exporters::{Exporter, Metric, MetricGenerator, MetricValueType};
use crate::sensors::{Sensor, Topology};
use chrono::Utc;
use std::collections::HashMap;
use std::time::Duration;
use tonic::transport::Endpoint;

use opentelemetry_proto::tonic::collector::metrics::v1::{
    ExportMetricsServiceRequest, metrics_service_client::MetricsServiceClient,
};
use opentelemetry_proto::tonic::common::v1::{InstrumentationScope, KeyValue, any_value};
use opentelemetry_proto::tonic::metrics::v1::{
    AggregationTemporality, Gauge, Metric as OtlpMetric, NumberDataPoint, ResourceMetrics,
    ScopeMetrics, Sum, number_data_point,
};
use opentelemetry_proto::tonic::resource::v1::Resource;

pub struct OtlpExporter {
    topo: Topology,
    hostname: String,
    args: ExporterArgs,
}

/// Arguments for the OTLP/gRPC exporter.
#[derive(clap::Args, Debug)]
pub struct ExporterArgs {
    /// OTLP/gRPC endpoint URL
    #[arg(long, default_value_t = String::from("http://localhost:4317"))]
    pub endpoint: String,

    /// Interval in seconds between metric exports
    #[arg(long, default_value_t = 30)]
    pub step: u64,

    /// Service name to use in OTLP resource attributes
    #[arg(long, default_value_t = String::from("scaphandre"))]
    pub service_name: String,

    /// Apply labels to metrics of processes that look like a Qemu/KVM virtual machine
    #[arg(long)]
    pub qemu: bool,

    /// Apply labels to metrics of processes running as containers
    #[arg(long)]
    pub containers: bool,

    /// When true, sum scaph_process_* metrics by exe+cmdline and drop the pid label
    #[arg(long, default_value_t = false)]
    pub aggregate_processes: bool,
}

impl OtlpExporter {
    /// Instantiates OtlpExporter and returns the instance.
    pub fn new(sensor: &dyn Sensor, args: ExporterArgs) -> OtlpExporter {
        let topo = sensor
            .get_topology()
            .expect("sensor topology should be available");
        let hostname = get_hostname();
        OtlpExporter {
            topo,
            hostname,
            args,
        }
    }
}

impl Exporter for OtlpExporter {
    fn run(&mut self) {
        info!(
            "{}: Starting OTLP exporter",
            Utc::now().format("%Y-%m-%dT%H:%M:%S")
        );

        let rt = tokio::runtime::Runtime::new().expect("Failed to create tokio runtime");

        rt.block_on(async {
            let endpoint = match Endpoint::from_shared(self.args.endpoint.clone()) {
                Ok(ep) => ep
                    .connect_timeout(Duration::from_secs(10))
                    .timeout(Duration::from_secs(10))
                    .tcp_keepalive(Some(Duration::from_secs(60)))
                    .http2_keep_alive_interval(Duration::from_secs(30))
                    .keep_alive_timeout(Duration::from_secs(10))
                    .keep_alive_while_idle(true),
                Err(e) => {
                    error!("Invalid OTLP endpoint {}: {}", self.args.endpoint, e);
                    return;
                }
            };
            let mut client = MetricsServiceClient::new(endpoint.connect_lazy());

            let mut metric_generator = MetricGenerator::new(
                self.topo.clone(),
                self.hostname.clone(),
                self.args.qemu,
                self.args.containers,
            );

            loop {
                metric_generator.topology.refresh();
                metric_generator.gen_all_metrics();
                let mut metrics = metric_generator.pop_metrics();

                if self.args.aggregate_processes {
                    metrics = aggregate_process_metrics(metrics);
                }

                let request =
                    build_export_request(&metrics, &self.args.service_name, &self.hostname);

                match client.export(request).await {
                    Ok(_) => debug!("OTLP export succeeded"),
                    Err(e) => warn!("OTLP export failed: {}", e),
                }

                tokio::time::sleep(Duration::from_secs(self.args.step)).await;
            }
        });
    }

    fn kind(&self) -> &str {
        "otlp"
    }
}

/// Aggregate scaph_process_* metrics by (exe, cmdline), summing values and
/// dropping the pid label to eliminate per-PID churn.
fn aggregate_process_metrics(metrics: Vec<Metric>) -> Vec<Metric> {
    let mut process_metrics: HashMap<String, Metric> = HashMap::new();
    let mut non_process_metrics: Vec<Metric> = Vec::new();

    for metric in metrics {
        if metric.name.starts_with("scaph_process_") {
            let exe = metric.attributes.get("exe").cloned().unwrap_or_default();
            let cmdline = metric
                .attributes
                .get("cmdline")
                .cloned()
                .unwrap_or_default();
            let key = format!("{}|{}|{}", metric.name, exe, cmdline);

            if let Some(existing) = process_metrics.get_mut(&key) {
                let new_value = sum_metric_values(&existing.metric_value, &metric.metric_value);
                existing.metric_value = new_value;
                if metric.timestamp > existing.timestamp {
                    existing.timestamp = metric.timestamp;
                }
            } else {
                let aggregated = Metric {
                    name: metric.name.clone(),
                    metric_type: metric.metric_type.clone(),
                    ttl: metric.ttl,
                    hostname: metric.hostname.clone(),
                    state: metric.state.clone(),
                    tags: metric.tags.clone(),
                    attributes: {
                        let mut attrs = metric.attributes.clone();
                        attrs.remove("pid");
                        attrs
                    },
                    description: metric.description.clone(),
                    metric_value: metric.metric_value.clone(),
                    timestamp: metric.timestamp,
                };
                process_metrics.insert(key, aggregated);
            }
        } else {
            non_process_metrics.push(metric);
        }
    }

    let mut result = non_process_metrics;
    result.extend(process_metrics.into_values());
    result
}

/// Sum two MetricValueType values.
fn sum_metric_values(a: &MetricValueType, b: &MetricValueType) -> MetricValueType {
    match (a, b) {
        (MetricValueType::IntUnsigned(x), MetricValueType::IntUnsigned(y)) => {
            MetricValueType::IntUnsigned(x + y)
        }
        (MetricValueType::Text(a_str), MetricValueType::Text(b_str)) => {
            let a_val: f64 = parse_metric_text(a_str);
            let b_val: f64 = parse_metric_text(b_str);
            MetricValueType::Text((a_val + b_val).to_string())
        }
        (MetricValueType::Text(a_str), MetricValueType::IntUnsigned(y)) => {
            let a_val: f64 = parse_metric_text(a_str);
            MetricValueType::Text((a_val + *y as f64).to_string())
        }
        (MetricValueType::IntUnsigned(x), MetricValueType::Text(b_str)) => {
            let b_val: f64 = parse_metric_text(b_str);
            MetricValueType::Text((*x as f64 + b_val).to_string())
        }
    }
}

/// Parse a Text metric value as f64, returning 0.0 on failure.
fn parse_metric_text(text: &str) -> f64 {
    text.parse::<f64>().unwrap_or(0.0)
}

/// Helper to create a KeyValue with a string value.
fn string_key_value(key: &str, value: &str) -> KeyValue {
    KeyValue {
        key: key.to_string(),
        value: Some(opentelemetry_proto::tonic::common::v1::AnyValue {
            value: Some(any_value::Value::StringValue(value.to_string())),
        }),
        key_strindex: 0,
    }
}

/// Build an ExportMetricsServiceRequest from scaphandre metrics.
fn build_export_request(
    metrics: &[Metric],
    service_name: &str,
    hostname: &str,
) -> ExportMetricsServiceRequest {
    let resource = Resource {
        attributes: vec![
            string_key_value("service.name", service_name),
            string_key_value("host.name", hostname),
        ],
        dropped_attributes_count: 0,
        entity_refs: vec![],
    };

    let otlp_metrics: Vec<OtlpMetric> = metrics.iter().map(convert_to_otlp_metric).collect();

    let scope_metrics = ScopeMetrics {
        scope: Some(InstrumentationScope {
            name: "scaphandre".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            attributes: vec![],
            dropped_attributes_count: 0,
        }),
        metrics: otlp_metrics,
        schema_url: String::new(),
    };

    ExportMetricsServiceRequest {
        resource_metrics: vec![ResourceMetrics {
            resource: Some(resource),
            scope_metrics: vec![scope_metrics],
            schema_url: String::new(),
        }],
    }
}

/// Convert a scaphandre Metric to an OTLP Metric.
fn convert_to_otlp_metric(metric: &Metric) -> OtlpMetric {
    let attributes: Vec<KeyValue> = metric
        .attributes
        .iter()
        .map(|(k, v)| string_key_value(k, v))
        .collect();

    let timestamp_nanos = metric.timestamp.as_nanos() as u64;

    let value = match &metric.metric_value {
        MetricValueType::Text(text) => {
            if let Ok(v) = text.parse::<f64>() {
                Some(number_data_point::Value::AsDouble(v))
            } else if let Ok(v) = text.parse::<i64>() {
                Some(number_data_point::Value::AsInt(v))
            } else {
                Some(number_data_point::Value::AsDouble(0.0))
            }
        }
        MetricValueType::IntUnsigned(v) => Some(number_data_point::Value::AsInt(*v as i64)),
    };

    let data_point = NumberDataPoint {
        attributes,
        start_time_unix_nano: timestamp_nanos,
        time_unix_nano: timestamp_nanos,
        flags: 0,
        exemplars: vec![],
        value,
    };

    match metric.metric_type.as_str() {
        "counter" => OtlpMetric {
            name: metric.name.clone(),
            description: metric.description.clone(),
            unit: String::new(),
            metadata: vec![],
            data: Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Sum(
                Sum {
                    data_points: vec![data_point],
                    aggregation_temporality: AggregationTemporality::Cumulative as i32,
                    is_monotonic: true,
                },
            )),
        },
        _ => OtlpMetric {
            name: metric.name.clone(),
            description: metric.description.clone(),
            unit: String::new(),
            metadata: vec![],
            data: Some(
                opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(Gauge {
                    data_points: vec![data_point],
                }),
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_metric(
        name: &str,
        metric_type: &str,
        value: MetricValueType,
        attributes: HashMap<String, String>,
    ) -> Metric {
        Metric {
            name: name.to_string(),
            metric_type: metric_type.to_string(),
            ttl: 60.0,
            hostname: "testhost".to_string(),
            state: "ok".to_string(),
            tags: vec![],
            attributes,
            description: "test metric".to_string(),
            metric_value: value,
            timestamp: Duration::from_secs(1000),
        }
    }

    #[test]
    fn test_gauge_conversion() {
        let metric = make_metric(
            "scaph_host_power_microwatts",
            "gauge",
            MetricValueType::Text("12345.67".to_string()),
            HashMap::new(),
        );

        let otlp = convert_to_otlp_metric(&metric);
        assert_eq!(otlp.name, "scaph_host_power_microwatts");

        match otlp.data {
            Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(gauge)) => {
                assert_eq!(gauge.data_points.len(), 1);
                let dp = &gauge.data_points[0];
                match dp.value {
                    Some(number_data_point::Value::AsDouble(v)) => {
                        assert!((v - 12345.67).abs() < 0.01);
                    }
                    _ => panic!("Expected AsDouble value"),
                }
            }
            _ => panic!("Expected Gauge"),
        }
    }

    #[test]
    fn test_counter_conversion() {
        let metric = make_metric(
            "scaph_host_energy_microjoules",
            "counter",
            MetricValueType::Text("999888777.0".to_string()),
            HashMap::new(),
        );

        let otlp = convert_to_otlp_metric(&metric);
        assert_eq!(otlp.name, "scaph_host_energy_microjoules");

        match otlp.data {
            Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Sum(sum)) => {
                assert_eq!(sum.data_points.len(), 1);
                let dp = &sum.data_points[0];
                match dp.value {
                    Some(number_data_point::Value::AsDouble(v)) => {
                        assert!((v - 999888777.0).abs() < 0.01);
                    }
                    _ => panic!("Expected AsDouble value"),
                }
                assert_eq!(
                    sum.aggregation_temporality,
                    AggregationTemporality::Cumulative as i32
                );
                assert!(sum.is_monotonic);
            }
            _ => panic!("Expected Sum"),
        }
    }

    #[test]
    fn test_text_float_parsing() {
        let metric = make_metric(
            "test_float",
            "gauge",
            MetricValueType::Text("3.14159".to_string()),
            HashMap::new(),
        );
        let otlp = convert_to_otlp_metric(&metric);
        match otlp.data {
            Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(gauge)) => {
                let dp = &gauge.data_points[0];
                match dp.value {
                    Some(number_data_point::Value::AsDouble(v)) => {
                        assert!((v - 3.14159).abs() < 0.0001);
                    }
                    _ => panic!("Expected AsDouble"),
                }
            }
            _ => panic!("Expected Gauge"),
        }
    }

    #[test]
    fn test_text_int_parsing() {
        let metric = make_metric(
            "test_int",
            "gauge",
            MetricValueType::Text("42".to_string()),
            HashMap::new(),
        );
        let otlp = convert_to_otlp_metric(&metric);
        match otlp.data {
            Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(gauge)) => {
                let dp = &gauge.data_points[0];
                // "42" parses as f64 first
                match dp.value {
                    Some(number_data_point::Value::AsDouble(v)) => {
                        assert!((v - 42.0).abs() < 0.01);
                    }
                    _ => panic!("Expected AsDouble"),
                }
            }
            _ => panic!("Expected Gauge"),
        }
    }

    #[test]
    fn test_int_unsigned_parsing() {
        let metric = make_metric(
            "test_unsigned",
            "gauge",
            MetricValueType::IntUnsigned(98765),
            HashMap::new(),
        );
        let otlp = convert_to_otlp_metric(&metric);
        match otlp.data {
            Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(gauge)) => {
                let dp = &gauge.data_points[0];
                match dp.value {
                    Some(number_data_point::Value::AsInt(v)) => {
                        assert_eq!(v, 98765);
                    }
                    _ => panic!("Expected AsInt"),
                }
            }
            _ => panic!("Expected Gauge"),
        }
    }

    #[test]
    fn test_invalid_text_handling() {
        let metric = make_metric(
            "test_invalid",
            "gauge",
            MetricValueType::Text("not-a-number".to_string()),
            HashMap::new(),
        );
        let otlp = convert_to_otlp_metric(&metric);
        match otlp.data {
            Some(opentelemetry_proto::tonic::metrics::v1::metric::Data::Gauge(gauge)) => {
                let dp = &gauge.data_points[0];
                match dp.value {
                    Some(number_data_point::Value::AsDouble(v)) => {
                        assert!((v - 0.0).abs() < 0.001);
                    }
                    _ => panic!("Expected AsDouble fallback"),
                }
            }
            _ => panic!("Expected Gauge"),
        }
    }

    #[test]
    fn test_aggregate_processes_sums_across_pids() {
        let mut attrs1 = HashMap::new();
        attrs1.insert("pid".to_string(), "100".to_string());
        attrs1.insert("exe".to_string(), "/usr/bin/myapp".to_string());
        attrs1.insert("cmdline".to_string(), "/usr/bin/myapp --serve".to_string());

        let mut attrs2 = HashMap::new();
        attrs2.insert("pid".to_string(), "200".to_string());
        attrs2.insert("exe".to_string(), "/usr/bin/myapp".to_string());
        attrs2.insert("cmdline".to_string(), "/usr/bin/myapp --serve".to_string());

        let mut attrs3 = HashMap::new();
        attrs3.insert("pid".to_string(), "300".to_string());
        attrs3.insert("exe".to_string(), "/usr/bin/other".to_string());
        attrs3.insert("cmdline".to_string(), "/usr/bin/other".to_string());

        let metrics = vec![
            make_metric(
                "scaph_process_power_consumption_microwatts",
                "gauge",
                MetricValueType::Text("100.0".to_string()),
                attrs1,
            ),
            make_metric(
                "scaph_process_power_consumption_microwatts",
                "gauge",
                MetricValueType::Text("200.0".to_string()),
                attrs2,
            ),
            make_metric(
                "scaph_process_power_consumption_microwatts",
                "gauge",
                MetricValueType::Text("50.0".to_string()),
                attrs3,
            ),
        ];

        let aggregated = aggregate_process_metrics(metrics);
        assert_eq!(aggregated.len(), 2);

        let myapp = aggregated
            .iter()
            .find(|m| m.attributes.get("exe").unwrap() == "/usr/bin/myapp")
            .expect("myapp metric should exist");
        let other = aggregated
            .iter()
            .find(|m| m.attributes.get("exe").unwrap() == "/usr/bin/other")
            .expect("other metric should exist");

        assert!(!myapp.attributes.contains_key("pid"));
        assert!(!other.attributes.contains_key("pid"));

        match &myapp.metric_value {
            MetricValueType::Text(v) => {
                let val: f64 = v.parse().unwrap();
                assert!((val - 300.0).abs() < 0.01, "Expected 300.0, got {}", val);
            }
            _ => panic!("Expected Text"),
        }

        match &other.metric_value {
            MetricValueType::Text(v) => {
                let val: f64 = v.parse().unwrap();
                assert!((val - 50.0).abs() < 0.01, "Expected 50.0, got {}", val);
            }
            _ => panic!("Expected Text"),
        }
    }

    #[test]
    fn test_aggregate_processes_with_int_unsigned() {
        let mut attrs1 = HashMap::new();
        attrs1.insert("pid".to_string(), "10".to_string());
        attrs1.insert("exe".to_string(), "/bin/foo".to_string());
        attrs1.insert("cmdline".to_string(), "/bin/foo".to_string());

        let mut attrs2 = HashMap::new();
        attrs2.insert("pid".to_string(), "20".to_string());
        attrs2.insert("exe".to_string(), "/bin/foo".to_string());
        attrs2.insert("cmdline".to_string(), "/bin/foo".to_string());

        let metrics = vec![
            make_metric(
                "scaph_process_something",
                "gauge",
                MetricValueType::IntUnsigned(10),
                attrs1,
            ),
            make_metric(
                "scaph_process_something",
                "gauge",
                MetricValueType::IntUnsigned(25),
                attrs2,
            ),
        ];

        let aggregated = aggregate_process_metrics(metrics);
        assert_eq!(aggregated.len(), 1);

        match &aggregated[0].metric_value {
            MetricValueType::IntUnsigned(v) => assert_eq!(*v, 35),
            _ => panic!("Expected IntUnsigned"),
        }
        assert!(!aggregated[0].attributes.contains_key("pid"));
    }

    #[test]
    fn test_aggregate_processes_preserves_non_process_metrics() {
        let mut attrs = HashMap::new();
        attrs.insert("pid".to_string(), "1".to_string());
        attrs.insert("exe".to_string(), "/bin/sh".to_string());

        let metrics = vec![
            make_metric(
                "scaph_host_power_microwatts",
                "gauge",
                MetricValueType::Text("5000.0".to_string()),
                HashMap::new(),
            ),
            make_metric(
                "scaph_process_power_consumption_microwatts",
                "gauge",
                MetricValueType::Text("100.0".to_string()),
                attrs,
            ),
        ];

        let aggregated = aggregate_process_metrics(metrics);
        assert_eq!(aggregated.len(), 2);

        let host_metric = aggregated
            .iter()
            .find(|m| m.name == "scaph_host_power_microwatts")
            .expect("host metric should be preserved");
        assert_eq!(host_metric.metric_value.to_string(), "5000.0".to_string());
    }

    #[test]
    fn test_sum_metric_values_mixed_types() {
        let a = MetricValueType::Text("10.5".to_string());
        let b = MetricValueType::IntUnsigned(5);
        let result = sum_metric_values(&a, &b);
        match result {
            MetricValueType::Text(v) => {
                let val: f64 = v.parse().unwrap();
                assert!((val - 15.5).abs() < 0.01);
            }
            _ => panic!("Expected Text"),
        }
    }

    #[test]
    fn test_parse_metric_text_valid_and_invalid() {
        assert!((parse_metric_text("123.456") - 123.456).abs() < 0.001);
        assert!((parse_metric_text("-10") - (-10.0)).abs() < 0.001);
        assert!((parse_metric_text("0") - 0.0).abs() < 0.001);
        assert!((parse_metric_text("not-a-number") - 0.0).abs() < 0.001);
        assert!((parse_metric_text("") - 0.0).abs() < 0.001);
    }
}
