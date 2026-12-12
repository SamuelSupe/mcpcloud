package shared

import "strings"

// AWS Resource Explorer can return a CloudFormation type or a service:type
// identifier. Use the same exact mapping for DSL rows and native product lists.
// https://docs.aws.amazon.com/resource-explorer/latest/userguide/supported-resource-types.html
func awsInventoryType(nativeType string) (domain, kind, product string) {
	switch strings.ToLower(nativeType) {
	case "aws::ec2::instance", "ec2:instance":
		return "compute", "instance", "aws.compute.list_instances"
	case "aws::ec2::volume", "ec2:volume":
		return "compute", "disk", "aws.compute.list_disks"
	case "aws::ec2::snapshot", "ec2:snapshot":
		return "compute", "snapshot", ""
	case "aws::s3::bucket", "s3:bucket":
		return "storage", "bucket", "aws.storage.list_buckets"
	case "aws::ec2::eip", "ec2:eip", "ec2:elastic-ip":
		return "network", "public_ip", "aws.network.list_resources"
	case "aws::ec2::natgateway", "ec2:natgateway", "ec2:nat-gateway":
		return "network", "nat_gateway", "aws.network.list_resources"
	case "aws::ec2::vpc", "ec2:vpc":
		return "network", "network", "aws.network.list_resources"
	case "aws::ec2::networkinterface", "ec2:network-interface":
		return "network", "network_interface", "aws.network.list_resources"
	case "aws::ec2::securitygroup", "ec2:security-group":
		return "network", "security_group", "aws.network.list_resources"
	case "aws::ec2::subnet", "ec2:subnet":
		return "network", "subnet", "aws.network.list_resources"
	case "aws::elasticloadbalancing::loadbalancer", "aws::elasticloadbalancingv2::loadbalancer",
		"elasticloadbalancing:loadbalancer", "elasticloadbalancingv2:loadbalancer",
		"elasticloadbalancing:loadbalancer/app", "elasticloadbalancing:loadbalancer/net", "elasticloadbalancing:loadbalancer/gwy":
		return "network", "load_balancer", "aws.network.list_resources"
	case "aws::iam::user", "iam:user":
		return "iam", "user", "aws.iam.list_resources"
	case "aws::iam::group", "iam:group":
		return "iam", "group", "aws.iam.list_resources"
	case "aws::iam::role", "iam:role":
		return "iam", "role", "aws.iam.list_resources"
	case "aws::iam::policy", "aws::iam::managedpolicy", "iam:policy":
		return "iam", "policy", "aws.iam.list_resources"
	case "aws::elasticache::cachecluster", "aws::elasticache::replicationgroup", "elasticache:cache-cluster",
		"elasticache:replication-group", "elasticache:cluster", "elasticache:replicationgroup":
		return "database", "cache", "aws.database.list_resources"
	case "aws::rds::dbcluster", "rds:cluster", "aws::rds::dbinstance", "rds:db":
		return "database", "database", "aws.database.list_resources"
	case "aws::eks::cluster", "eks:cluster":
		return "kubernetes", "cluster", "aws.kubernetes.list_resources"
	case "aws::eks::nodegroup", "eks:nodegroup":
		return "kubernetes", "node_pool", "aws.kubernetes.list_resources"
	case "aws::cloudwatch::alarm", "cloudwatch:alarm":
		return "monitoring", "alarm", "aws.monitoring.list_alarms"
	case "aws::logs::loggroup", "logs:log-group":
		return "logging", "log_group", "aws.logging.list_resources"
	case "aws::cloudtrail::trail", "cloudtrail:trail":
		return "logging", "log_group", ""
	default:
		return "other", "resource", ""
	}
}
