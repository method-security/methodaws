package enumerate

import (
	"context"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	ec2aws "github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"
)

type instanceClientStub struct {
	networkStub
	inputs []*ec2aws.DescribeInstancesInput
	pages  []*ec2aws.DescribeInstancesOutput
	err    error
}

func (s *instanceClientStub) DescribeInstances(_ context.Context, input *ec2aws.DescribeInstancesInput, _ ...func(*ec2aws.Options)) (*ec2aws.DescribeInstancesOutput, error) {
	s.inputs = append(s.inputs, input)
	if s.err != nil {
		return nil, s.err
	}
	page := s.pages[0]
	s.pages = s.pages[1:]
	return page, nil
}

func TestInstanceResolverPreservesExplicitInterfaceNetworks(t *testing.T) {
	client := &instanceClientStub{pages: []*ec2aws.DescribeInstancesOutput{{Reservations: []types.Reservation{{
		OwnerId: aws.String("210987654321"),
		Instances: []types.Instance{{
			InstanceId: aws.String("i-0123456789abcdef0"), VpcId: aws.String("vpc-primary"), SubnetId: aws.String("subnet-primary"),
			PrivateIpAddress: aws.String("10.0.0.7"),
			NetworkInterfaces: []types.InstanceNetworkInterface{
				{NetworkInterfaceId: aws.String("eni-primary"), OwnerId: aws.String("210987654321"), VpcId: aws.String("vpc-primary"), SubnetId: aws.String("subnet-primary"),
					PrivateIpAddresses: []types.InstancePrivateIpAddress{{PrivateIpAddress: aws.String("10.0.0.7"), Primary: aws.Bool(true)}},
					Ipv6Addresses:      []types.InstanceIpv6Address{{Ipv6Address: aws.String("fd00::7")}}},
				{NetworkInterfaceId: aws.String("eni-secondary"), OwnerId: aws.String("210987654321"), VpcId: aws.String("vpc-secondary"),
					PrivateIpAddresses: []types.InstancePrivateIpAddress{{PrivateIpAddress: aws.String("10.1.0.7")}}},
			},
		}},
	}}}}}
	resolver := NewInstanceResolver(client, "us-east-1")
	instance, errs := resolver.Resolve(context.Background(), "i-0123456789abcdef0")
	require.Empty(t, errs)
	require.Equal(t, []string{"i-0123456789abcdef0"}, client.inputs[0].InstanceIds)
	require.Empty(t, client.inputs[0].Filters)
	require.Equal(t, "arn:aws:ec2:us-east-1:210987654321:instance/i-0123456789abcdef0", instance.Identification.Arn)
	require.Equal(t, "vpc-primary", instance.Resources.Vpc.Id)
	// The network resolver reports the actual VPC owner, independent of the instance owner.
	require.Equal(t, "123456789012", instance.Resources.Vpc.OwnerId)
	require.Len(t, instance.Resources.NetworkInterfaces, 2)
	primary, secondary := instance.Resources.NetworkInterfaces[0], instance.Resources.NetworkInterfaces[1]
	require.Equal(t, "vpc-primary", primary.Resources.Vpc.Id)
	require.Equal(t, "10.0.0.7", primary.Configuration.PrivateIpAddresses[0].PrivateIpAddress)
	require.Equal(t, []string{"fd00::7"}, primary.Configuration.Ipv6Addresses)
	require.Equal(t, "vpc-secondary", secondary.Resources.Vpc.Id)
	require.Equal(t, "10.1.0.7", secondary.Configuration.PrivateIpAddresses[0].PrivateIpAddress)
	_, errs = resolver.Resolve(context.Background(), "i-0123456789abcdef0")
	require.Empty(t, errs)
	require.Len(t, client.inputs, 1)
}

func TestInstanceResolverDoesNotSubstituteAnotherInstance(t *testing.T) {
	client := &instanceClientStub{pages: []*ec2aws.DescribeInstancesOutput{
		{Reservations: []types.Reservation{{OwnerId: aws.String("123456789012"), Instances: []types.Instance{{InstanceId: aws.String("i-other")}}}}, NextToken: aws.String("next")},
		{},
	}}
	instance, errs := NewInstanceResolver(client, "us-east-1").Resolve(context.Background(), "i-requested")
	require.Nil(t, instance)
	require.Len(t, errs, 1)
	require.Contains(t, errs[0], "not returned")
	require.Len(t, client.inputs, 2)
	for _, input := range client.inputs {
		require.Equal(t, []string{"i-requested"}, input.InstanceIds)
	}
}

func TestInstanceResolverReportsAndCachesLookupFailure(t *testing.T) {
	client := &instanceClientStub{err: fmt.Errorf("AccessDenied")}
	resolver := NewInstanceResolver(client, "us-east-1")
	for range 2 {
		instance, errs := resolver.Resolve(context.Background(), "i-0123456789abcdef0")
		require.Nil(t, instance)
		require.Len(t, errs, 1)
		require.Contains(t, errs[0], "AccessDenied")
	}
	require.Len(t, client.inputs, 1)
}
