package enumerate

import (
	"context"
	"fmt"
	"testing"

	"github.com/Method-Security/methodaws/internal/networkreferences"
	"github.com/aws/aws-sdk-go-v2/aws"
	ec2aws "github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type networkStub struct{}

func (networkStub) DescribeVpcs(_ context.Context, input *ec2aws.DescribeVpcsInput, _ ...func(*ec2aws.Options)) (*ec2aws.DescribeVpcsOutput, error) {
	return &ec2aws.DescribeVpcsOutput{Vpcs: []types.Vpc{{VpcId: &input.VpcIds[0], OwnerId: aws.String("123456789012")}}}, nil
}

func (networkStub) DescribeSubnets(_ context.Context, input *ec2aws.DescribeSubnetsInput, _ ...func(*ec2aws.Options)) (*ec2aws.DescribeSubnetsOutput, error) {
	return &ec2aws.DescribeSubnetsOutput{Subnets: []types.Subnet{{SubnetId: &input.SubnetIds[0], OwnerId: aws.String("123456789012")}}}, nil
}

func (networkStub) DescribeSecurityGroups(_ context.Context, input *ec2aws.DescribeSecurityGroupsInput, _ ...func(*ec2aws.Options)) (*ec2aws.DescribeSecurityGroupsOutput, error) {
	return &ec2aws.DescribeSecurityGroupsOutput{SecurityGroups: []types.SecurityGroup{{GroupId: &input.GroupIds[0], OwnerId: aws.String("123456789012")}}}, nil
}

func testNetworkResolver(region string) *networkreferences.Resolver {
	return networkreferences.New(networkStub{}, region)
}

func TestConvertInstanceUsesResourceOwnersForARNs(t *testing.T) {
	t.Parallel()

	instance, errors := convertInstanceToFern(context.Background(), types.Instance{
		InstanceId: aws.String("i-0123456789abcdef0"),
		IamInstanceProfile: &types.IamInstanceProfile{
			Arn: aws.String("arn:aws:iam::123456789012:instance-profile/example"),
		},
		NetworkInterfaces: []types.InstanceNetworkInterface{
			{
				NetworkInterfaceId: aws.String("eni-0123456789abcdef0"),
				OwnerId:            aws.String("210987654321"),
				VpcId:              aws.String("vpc-0123456789abcdef0"),
			},
		},
	}, "us-east-1", "123456789012", testNetworkResolver("us-east-1"))

	require.Empty(t, errors)
	require.NotNil(t, instance)
	assert.Equal(t, "arn:aws:ec2:us-east-1:123456789012:instance/i-0123456789abcdef0", instance.Identification.Arn)
	assert.Equal(t, "i-0123456789abcdef0", instance.Identification.Id)
	require.NotNil(t, instance.Resources)
	assert.Nil(t, instance.Resources.IamRole)
	require.Len(t, instance.Resources.NetworkInterfaces, 1)
	assert.Equal(t, "arn:aws:ec2:us-east-1:210987654321:network-interface/eni-0123456789abcdef0", instance.Resources.NetworkInterfaces[0].Identification.Arn)
}

func TestConvertNetworkInterfacesIncludesEveryPrivateIPAddress(t *testing.T) {
	t.Parallel()

	interfaces, errs := convertNetworkInterfaces(context.Background(), []types.InstanceNetworkInterface{{
		NetworkInterfaceId: aws.String("eni-0123456789abcdef0"),
		OwnerId:            aws.String("123456789012"),
		VpcId:              aws.String("vpc-0123456789abcdef0"),
		PrivateIpAddresses: []types.InstancePrivateIpAddress{
			{PrivateIpAddress: aws.String("10.0.0.10"), Primary: aws.Bool(true)},
			{PrivateIpAddress: aws.String("10.0.0.11"), Primary: aws.Bool(false)},
		},
	}}, "us-east-1", testNetworkResolver("us-east-1"))

	require.Empty(t, errs)
	require.Len(t, interfaces, 1)
	require.Len(t, interfaces[0].Configuration.PrivateIpAddresses, 2)
	assert.Equal(t, "10.0.0.10", interfaces[0].Configuration.PrivateIpAddresses[0].PrivateIpAddress)
	assert.True(t, aws.ToBool(interfaces[0].Configuration.PrivateIpAddresses[0].Primary))
	assert.Equal(t, "10.0.0.11", interfaces[0].Configuration.PrivateIpAddresses[1].PrivateIpAddress)
}

func TestConvertInstanceTypePreservesAWSValue(t *testing.T) {
	t.Parallel()

	instanceType := types.InstanceType("m8g.48xlarge")

	assert.Equal(t, "m8g.48xlarge", aws.ToString(convertInstanceType(instanceType)))
	assert.Nil(t, convertInstanceType(""))
}

func TestInstanceARNPartitions(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ region, partition string }{
		{"us-east-1", "aws"}, {"cn-north-1", "aws-cn"}, {"us-gov-west-1", "aws-us-gov"},
	} {
		t.Run(tc.region, func(t *testing.T) {
			instance, errs := convertInstanceToFern(context.Background(), types.Instance{
				InstanceId: aws.String("i-0123456789abcdef0"),
				NetworkInterfaces: []types.InstanceNetworkInterface{{
					NetworkInterfaceId: aws.String("eni-0123456789abcdef0"),
					OwnerId:            aws.String("123456789012"), VpcId: aws.String("vpc-0123456789abcdef0"),
				}},
			}, tc.region, "123456789012", testNetworkResolver(tc.region))
			require.Empty(t, errs)
			require.NotNil(t, instance)
			prefix := "arn:" + tc.partition + ":ec2:" + tc.region + ":123456789012:"
			assert.Equal(t, prefix+"instance/i-0123456789abcdef0", instance.Identification.Arn)
			assert.Equal(t, prefix+"network-interface/eni-0123456789abcdef0", instance.Resources.NetworkInterfaces[0].Identification.Arn)
		})
	}
}

func TestInvalidIdentityDoesNotEmitInstance(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ owner, region string }{
		{"", "us-east-1"}, {"123456789012", ""}, {"123456789012", "invalid"},
	} {
		instance, errs := convertInstanceToFern(context.Background(), types.Instance{
			InstanceId: aws.String("i-0123456789abcdef0"),
		}, tc.region, tc.owner, nil)
		assert.Nil(t, instance)
		assert.NotEmpty(t, errs)
	}
}

func TestInvalidInterfaceDoesNotDiscardInstanceOrOtherInterfaces(t *testing.T) {
	t.Parallel()
	instance, errs := convertInstanceToFern(context.Background(), types.Instance{
		InstanceId: aws.String("i-0123456789abcdef0"),
		NetworkInterfaces: []types.InstanceNetworkInterface{
			{NetworkInterfaceId: aws.String("eni-no-owner")},
			{
				NetworkInterfaceId: aws.String("eni-0123456789abcdef0"),
				OwnerId:            aws.String("123456789012"), VpcId: aws.String("vpc-0123456789abcdef0"),
				Groups: []types.GroupIdentifier{{GroupId: aws.String("sg-first")}, {}},
			},
			{
				NetworkInterfaceId: aws.String("eni-0123456789abcdef1"),
				OwnerId:            aws.String("123456789012"), VpcId: aws.String("vpc-0123456789abcdef0"),
				Groups: []types.GroupIdentifier{{GroupId: aws.String("sg-second")}},
			},
		},
	}, "us-east-1", "123456789012", testNetworkResolver("us-east-1"))
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0], "eni-no-owner")
	require.NotNil(t, instance)
	require.Len(t, instance.Resources.NetworkInterfaces, 2)
	assert.Equal(t, "arn:aws:ec2:us-east-1:123456789012:security-group/sg-first", instance.Resources.NetworkInterfaces[0].Resources.SecurityGroups[0].Arn)
	assert.Equal(t, "arn:aws:ec2:us-east-1:123456789012:security-group/sg-second", instance.Resources.NetworkInterfaces[1].Resources.SecurityGroups[0].Arn)
}

func TestConvertInstanceIncludesPrimaryVPC(t *testing.T) {
	t.Parallel()

	for _, withInterfaces := range []bool{false, true} {
		t.Run(fmt.Sprintf("interfaces=%t", withInterfaces), func(t *testing.T) {
			input := types.Instance{
				InstanceId:       aws.String("i-primary"),
				VpcId:            aws.String("vpc-primary"),
				SubnetId:         aws.String("subnet-primary"),
				PrivateIpAddress: aws.String("10.0.0.7"),
			}
			if withInterfaces {
				input.NetworkInterfaces = []types.InstanceNetworkInterface{
					{NetworkInterfaceId: aws.String("eni-secondary"), OwnerId: aws.String("210987654321"), VpcId: aws.String("vpc-secondary")},
					{NetworkInterfaceId: aws.String("eni-primary"), OwnerId: aws.String("210987654321"), VpcId: input.VpcId, SubnetId: input.SubnetId},
				}
			}
			instance, errs := convertInstanceToFern(context.Background(), input, "us-east-1", "210987654321", testNetworkResolver("us-east-1"))

			require.Empty(t, errs)
			require.NotNil(t, instance.Resources.Vpc)
			assert.Equal(t, "vpc-primary", instance.Resources.Vpc.Id)
			// Shared VPC identity uses the VPC owner, not the instance owner.
			assert.Equal(t, "arn:aws:ec2:us-east-1:123456789012:vpc/vpc-primary", instance.Resources.Vpc.Arn)
			require.Len(t, instance.Resources.Vpc.Subnets, 1)
			assert.Equal(t, "subnet-primary", instance.Resources.Vpc.Subnets[0].Id)
			assert.Equal(t, "10.0.0.7", aws.ToString(instance.Resources.Dns.PrivateIpAddress))
			if withInterfaces {
				assert.Equal(t, "vpc-secondary", instance.Resources.NetworkInterfaces[0].Resources.Vpc.Id)
			}
		})
	}
}

func TestConvertInstanceDoesNotInferMissingVPC(t *testing.T) {
	t.Parallel()

	instance, errs := convertInstanceToFern(context.Background(), types.Instance{
		InstanceId: aws.String("i-primary"),
		NetworkInterfaces: []types.InstanceNetworkInterface{{
			NetworkInterfaceId: aws.String("eni-secondary"),
			OwnerId:            aws.String("123456789012"),
			VpcId:              aws.String("vpc-secondary"),
		}},
	}, "us-east-1", "123456789012", testNetworkResolver("us-east-1"))

	require.Empty(t, errs)
	assert.Nil(t, instance.Resources.Vpc)
}

type unavailableVPCStub struct{ networkStub }

func (unavailableVPCStub) DescribeVpcs(context.Context, *ec2aws.DescribeVpcsInput, ...func(*ec2aws.Options)) (*ec2aws.DescribeVpcsOutput, error) {
	return nil, fmt.Errorf("VPC lookup denied")
}

func TestConvertInstancePreservesInstanceWhenVPCLookupFails(t *testing.T) {
	t.Parallel()

	instance, errs := convertInstanceToFern(context.Background(), types.Instance{
		InstanceId:       aws.String("i-primary"),
		VpcId:            aws.String("vpc-primary"),
		PrivateIpAddress: aws.String("10.0.0.7"),
	}, "us-east-1", "123456789012", networkreferences.New(unavailableVPCStub{}, "us-east-1"))

	require.NotNil(t, instance)
	assert.Nil(t, instance.Resources.Vpc)
	assert.Equal(t, "10.0.0.7", aws.ToString(instance.Resources.Dns.PrivateIpAddress))
	require.Len(t, errs, 1)
	assert.Contains(t, errs[0], "cannot resolve instance VPC reference:")
	assert.Contains(t, errs[0], "VPC lookup denied")
}
