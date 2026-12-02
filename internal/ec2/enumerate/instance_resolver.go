package enumerate

import (
	"context"
	"fmt"

	ec2fern "github.com/Method-Security/methodaws/generated/go/ec2"
	"github.com/Method-Security/methodaws/internal/networkreferences"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
)

type InstanceAPI interface {
	networkreferences.API
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
}

type instanceResult struct {
	instance *ec2fern.Ec2Instance
	errors   []string
}

// InstanceResolver retrieves only explicitly identified EC2 instances, never IP matches.
type InstanceResolver struct {
	client   InstanceAPI
	region   string
	networks *networkreferences.Resolver
	cache    map[string]instanceResult
}

func NewInstanceResolver(client InstanceAPI, region string) *InstanceResolver {
	return &InstanceResolver{client: client, region: region, networks: networkreferences.New(client, region), cache: make(map[string]instanceResult)}
}

func (r *InstanceResolver) Resolve(ctx context.Context, instanceID string) (*ec2fern.Ec2Instance, []string) {
	if instanceID == "" {
		return nil, []string{"Cannot resolve EC2 instance without an instance ID"}
	}
	if cached, ok := r.cache[instanceID]; ok {
		return cached.instance, cached.errors
	}
	result := r.resolve(ctx, instanceID)
	r.cache[instanceID] = result
	return result.instance, result.errors
}

func (r *InstanceResolver) resolve(ctx context.Context, instanceID string) instanceResult {
	paginator := ec2.NewDescribeInstancesPaginator(r.client, &ec2.DescribeInstancesInput{InstanceIds: []string{instanceID}})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			return instanceResult{errors: []string{fmt.Sprintf("Cannot describe EC2 instance %s: %s", instanceID, err)}}
		}
		for _, reservation := range page.Reservations {
			for _, instance := range reservation.Instances {
				if aws.ToString(instance.InstanceId) != instanceID {
					continue
				}
				converted, errs := convertInstanceToFern(ctx, instance, r.region, aws.ToString(reservation.OwnerId), r.networks)
				return instanceResult{instance: converted, errors: errs}
			}
		}
	}
	return instanceResult{errors: []string{fmt.Sprintf("EC2 instance %s was not returned by DescribeInstances", instanceID)}}
}
