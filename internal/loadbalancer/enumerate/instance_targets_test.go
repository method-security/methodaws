package loadbalancer

import (
	"context"
	"testing"

	ec2fern "github.com/Method-Security/methodaws/generated/go/ec2"
	lb "github.com/Method-Security/methodaws/generated/go/loadbalancer"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/require"
)

type targetInstanceStub struct {
	ids      []string
	instance *ec2fern.Ec2Instance
	errors   []string
}

func (s *targetInstanceStub) Resolve(_ context.Context, id string) (*ec2fern.Ec2Instance, []string) {
	s.ids = append(s.ids, id)
	return s.instance, s.errors
}

func TestTargetEnrichmentOnlyFollowsInstanceIDs(t *testing.T) {
	arn := "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0"
	instance := &ec2fern.Ec2Instance{Identification: &ec2fern.Ec2InstanceIdentificationInfo{Arn: arn}}
	resolver := &targetInstanceStub{instance: instance}
	targets := []*lb.Target{
		{Id: "10.0.0.7", Type: lb.TargetTypeIp},
		{Id: "i-0123456789abcdef0", Arn: &arn, Type: lb.TargetTypeInstance},
		{Id: "lambda-arn", Type: lb.TargetTypeLambda},
		{Id: "alb-arn", Type: lb.TargetTypeAlb},
	}
	require.Empty(t, addTargetInstances(context.Background(), resolver, targets))
	require.Equal(t, []string{"i-0123456789abcdef0"}, resolver.ids)
	require.Same(t, instance, targets[1].Ec2Instance)
	for _, index := range []int{0, 2, 3} {
		require.Nil(t, targets[index].Ec2Instance)
	}
}

func TestTargetIsPreservedOnLookupFailureOrOwnerMismatch(t *testing.T) {
	for _, resolver := range []*targetInstanceStub{
		{errors: []string{"AccessDenied"}},
		{instance: &ec2fern.Ec2Instance{Identification: &ec2fern.Ec2InstanceIdentificationInfo{Arn: "arn:aws:ec2:us-east-1:999999999999:instance/i-0123456789abcdef0"}}},
	} {
		target := &lb.Target{Id: "i-0123456789abcdef0", Type: lb.TargetTypeInstance, Arn: aws.String("arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0")}
		require.NotEmpty(t, addTargetInstances(context.Background(), resolver, []*lb.Target{target}))
		require.Nil(t, target.Ec2Instance)
		require.Equal(t, "i-0123456789abcdef0", target.Id)
	}
}
