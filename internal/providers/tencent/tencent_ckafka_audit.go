package tencent

import (
	"context"
	"github.com/SamuelSupe/cloudinquire/internal/lazyregexp"
	"github.com/SamuelSupe/cloudinquire/internal/model"
	"github.com/SamuelSupe/cloudinquire/internal/provider"
	"github.com/SamuelSupe/cloudinquire/internal/providers/shared"
	"math"
	"strings"
	"time"
)

const tencentKafkaAuditOperation = "tencent.cloudaudit.get_ckafka_delivery_evidence"

var kafkaTopicName = lazyregexp.New(`^[A-Za-z0-9._-]{1,249}$`)

func tencentKafkaAuditSpec() provider.Operation {
	op := shared.Operation(tencentKafkaAuditOperation, model.ProviderTencent, "cloudaudit", "Observe production on the CKafka topic configured for a CloudAudit track and UTC date", shared.DetailParameters("track_id", "utc_day"))
	op.CollectsProviderPages, op.RequestsPerRead = true, 2
	return shared.OperationEvidence(op, "sts:GetCallerIdentity cloudaudit:DescribeAuditTrack ckafka:DescribeTopic monitor:GetMonitorData", "attributes.posture.delivery_targets attributes.posture.ckafka_utc_day attributes.posture.ckafka_messages_observed attributes.posture.ckafka_hours_observed attributes.evidence")
}

func (a *tencentAdapter) collectCloudAuditKafka(ctx context.Context, signed tencentGroupRuleClient, day time.Time, destination string, page *provider.Page, budget int) error {
	op, region := signed.target.Op, signed.target.Region
	instance, topic, ok := strings.Cut(destination, "/")
	if !ok || !strings.HasPrefix(instance, "ckafka-") || !shared.CloudRegionPattern.MatchString(instance) || !kafkaTopicName.MatchString(topic) || topic == "." || topic == ".." {
		return shared.InvalidDatabaseResponse(op, "invalid CloudAudit CKafka instance/topic")
	}
	client, err := a.tencentClient("ckafka.tencentcloudapi.com", region, op)
	if err != nil {
		return err
	}
	offset, previousTotal := 0, -1
	topicID := ""
	for {
		if budget > 0 && budget-page.Requests < 2 {
			return &provider.Error{Code: "query_budget_exceeded", Operation: op}
		}
		var list struct {
			Result *struct {
				TotalCount *int
				TopicList  []struct{ TopicID, TopicName string }
			}
		}
		page.Requests++
		if err := signed.send(ctx, client, "ckafka", "2019-08-19", "DescribeTopic", map[string]any{"InstanceId": instance, "SearchWord": topic, "Offset": offset, "Limit": 50}, &list); err != nil {
			return err
		}
		r := list.Result
		if r == nil || r.TotalCount == nil || *r.TotalCount < offset || len(r.TopicList) > 50 || len(r.TopicList) > *r.TotalCount-offset || len(r.TopicList) == 0 && offset < *r.TotalCount {
			return shared.InvalidDatabaseResponse(op, "incomplete CKafka topic list")
		}
		if previousTotal >= 0 && previousTotal != *r.TotalCount {
			return &provider.Error{Code: "inventory_changed", Operation: op, Retryable: true, Message: "CKafka topic inventory changed"}
		}
		for _, item := range r.TopicList {
			if item.TopicName == topic {
				if topicID != "" || !shared.CloudRegionPattern.MatchString(item.TopicID) {
					return shared.InvalidDatabaseResponse(op, "ambiguous CKafka topic ID")
				}
				topicID = item.TopicID
			}
		}
		offset += len(r.TopicList)
		if offset == *r.TotalCount {
			break
		}
		previousTotal = *r.TotalCount
	}
	if topicID == "" {
		return shared.InvalidDatabaseResponse(op, "CKafka did not confirm the exact configured topic name")
	}
	client, err = a.tencentClient("monitor.tencentcloudapi.com", region, op)
	if err != nil {
		return err
	}
	end := day.Add(24 * time.Hour)
	if now := time.Now().UTC().Truncate(time.Hour); now.Before(end) {
		end = now
	}
	row := page.Rows[0]
	state := row["attributes"].(map[string]any)["evidence"].(map[string]any)
	total, hours := int64(0), 0
	if day.Before(end) {
		var result tencentKafkaMetric
		page.Requests++
		err = signed.send(ctx, client, "monitor", "2018-07-24", "GetMonitorData", map[string]any{
			"Namespace": "QCE/CKAFKA", "MetricName": "CtopicProCount", "Period": 3600, "StartTime": day.Format(time.RFC3339), "EndTime": end.Add(-time.Second).Format(time.RFC3339),
			"Instances": []map[string]any{{"Dimensions": []map[string]string{{"Name": "instanceId", "Value": instance}, {"Name": "topicId", "Value": topicID}}}},
		}, &result)
		if err != nil {
			return err
		}
		total, hours, err = result.count(instance, topicID, day, end)
		if err != nil {
			return err
		}
	}
	shared.SetPosture(row, "ckafka_hours_observed", hours)
	state["ckafka_topic_activity"] = "no_samples"
	if hours > 0 {
		shared.SetPosture(row, "ckafka_messages_observed", total)
		state["ckafka_topic_activity"] = "collected"
	}
	return nil
}

type tencentKafkaMetric struct {
	MetricName string
	Period     int
	DataPoints *[]struct {
		Dimensions []struct{ Name, Value string }
		Timestamps []int64
		Values     []*float64
	}
}

func (m tencentKafkaMetric) count(instance, topicID string, start, end time.Time) (int64, int, error) {
	invalid := shared.InvalidDatabaseResponse(tencentKafkaAuditOperation, "invalid CKafka metric, topic dimensions, or hourly samples")
	if m.MetricName != "CtopicProCount" || m.Period != 3600 || m.DataPoints == nil || len(*m.DataPoints) > 1 {
		return 0, 0, invalid
	}
	var total int64
	hours := 0
	for _, p := range *m.DataPoints {
		dims := map[string]string{}
		for _, d := range p.Dimensions {
			dims[d.Name] = d.Value
		}
		if len(p.Dimensions) != 2 || dims["instanceId"] != instance || dims["topicId"] != topicID || len(p.Timestamps) != len(p.Values) || len(p.Timestamps) > 24 {
			return 0, 0, invalid
		}
		seen := map[int64]bool{}
		for i, ts := range p.Timestamps {
			if ts < start.Unix() || ts >= end.Unix() || ts%3600 != 0 || seen[ts] {
				return 0, 0, invalid
			}
			seen[ts] = true
			if p.Values[i] == nil {
				continue
			}
			n := *p.Values[i]
			if n < 0 || n >= 1<<53 || math.Trunc(n) != n {
				return 0, 0, invalid
			}
			total += int64(n)
			hours++
		}
	}
	return total, hours, nil
}
