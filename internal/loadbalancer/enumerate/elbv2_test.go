package loadbalancer

import (
	"context"
	"errors"
	"testing"

	"github.com/Method-Security/methodaws/generated/go/common"
	loadbalancerfern "github.com/Method-Security/methodaws/generated/go/loadbalancer"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbv2types "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type stubELBV2ResourceClient struct {
	targetGroupInput  *elasticloadbalancingv2.DescribeTargetGroupsInput
	targetGroupOutput *elasticloadbalancingv2.DescribeTargetGroupsOutput
	certificatePages  []*elasticloadbalancingv2.DescribeListenerCertificatesOutput
	targetHealth      *elasticloadbalancingv2.DescribeTargetHealthOutput
	targetHealthErr   error
	listenerOutput    *elasticloadbalancingv2.DescribeListenersOutput
	certificateErr    error
}

func (s *stubELBV2ResourceClient) DescribeListeners(
	context.Context,
	*elasticloadbalancingv2.DescribeListenersInput,
	...func(*elasticloadbalancingv2.Options),
) (*elasticloadbalancingv2.DescribeListenersOutput, error) {
	if s.listenerOutput != nil {
		return s.listenerOutput, nil
	}
	return &elasticloadbalancingv2.DescribeListenersOutput{}, nil
}

func (s *stubELBV2ResourceClient) DescribeListenerCertificates(
	_ context.Context,
	_ *elasticloadbalancingv2.DescribeListenerCertificatesInput,
	_ ...func(*elasticloadbalancingv2.Options),
) (*elasticloadbalancingv2.DescribeListenerCertificatesOutput, error) {
	if s.certificateErr != nil {
		return nil, s.certificateErr
	}
	output := s.certificatePages[0]
	s.certificatePages = s.certificatePages[1:]
	return output, nil
}

func TestListenerRetainsDefaultCertificateWhenCertificateListingFails(t *testing.T) {
	t.Parallel()

	client := &stubELBV2ResourceClient{
		listenerOutput: &elasticloadbalancingv2.DescribeListenersOutput{Listeners: []elbv2types.Listener{{
			ListenerArn: aws.String("listener"),
			Certificates: []elbv2types.Certificate{{
				CertificateArn: aws.String("default-certificate"),
			}}},
		}},
		certificateErr: errors.New("certificate listing denied"),
	}

	listeners, errs := listenersForLoadBalancerV2(context.Background(), client, aws.String("load-balancer"))

	require.Len(t, errs, 1)
	require.Contains(t, errs[0], "certificate listing denied")
	require.Len(t, listeners, 1)
	require.Len(t, listeners[0].Certificates, 1)
	assert.Equal(t, "default-certificate", listeners[0].Certificates[0].Arn)
	assert.True(t, listeners[0].Certificates[0].IsDefault)
}

func TestListenerCertificateMergePreservesDefaultFlag(t *testing.T) {
	t.Parallel()

	client := &stubELBV2ResourceClient{
		listenerOutput: &elasticloadbalancingv2.DescribeListenersOutput{Listeners: []elbv2types.Listener{{
			ListenerArn: aws.String("listener"),
			Certificates: []elbv2types.Certificate{{
				CertificateArn: aws.String("default-certificate"),
			}},
		}}},
		certificatePages: []*elasticloadbalancingv2.DescribeListenerCertificatesOutput{{
			Certificates: []elbv2types.Certificate{{
				CertificateArn: aws.String("default-certificate"),
				IsDefault:      aws.Bool(true),
			}},
		}},
	}

	listeners, errs := listenersForLoadBalancerV2(context.Background(), client, aws.String("load-balancer"))

	require.Empty(t, errs)
	require.Len(t, listeners, 1)
	require.Len(t, listeners[0].Certificates, 1)
	assert.True(t, listeners[0].Certificates[0].IsDefault)
}

func (s *stubELBV2ResourceClient) DescribeTargetGroups(
	_ context.Context,
	input *elasticloadbalancingv2.DescribeTargetGroupsInput,
	_ ...func(*elasticloadbalancingv2.Options),
) (*elasticloadbalancingv2.DescribeTargetGroupsOutput, error) {
	s.targetGroupInput = input
	if s.targetGroupOutput != nil {
		return s.targetGroupOutput, nil
	}
	return &elasticloadbalancingv2.DescribeTargetGroupsOutput{}, nil
}

func (s *stubELBV2ResourceClient) DescribeTargetHealth(
	context.Context,
	*elasticloadbalancingv2.DescribeTargetHealthInput,
	...func(*elasticloadbalancingv2.Options),
) (*elasticloadbalancingv2.DescribeTargetHealthOutput, error) {
	return s.targetHealth, s.targetHealthErr
}

func TestTargetGroupsUseLoadBalancerFilter(t *testing.T) {
	client := &stubELBV2ResourceClient{}
	lbARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example/id"

	_, errs := targetGroupForLoadBalancerV2(context.Background(), client, &lbARN, "us-east-1", nil)

	require.Empty(t, errs)
	require.NotNil(t, client.targetGroupInput)
	assert.Equal(t, lbARN, aws.ToString(client.targetGroupInput.LoadBalancerArn))
}

func TestListenerCertificatesCollectEveryPage(t *testing.T) {
	client := &stubELBV2ResourceClient{certificatePages: []*elasticloadbalancingv2.DescribeListenerCertificatesOutput{
		{Certificates: []elbv2types.Certificate{{CertificateArn: aws.String("first")}}, NextMarker: aws.String("next")},
		{Certificates: []elbv2types.Certificate{{CertificateArn: aws.String("second")}}},
	}}

	certificates, errs := certificatesForListenerV2(context.Background(), client, aws.String("listener"))

	require.Empty(t, errs)
	require.Len(t, certificates, 2)
	assert.Equal(t, "first", certificates[0].Arn)
	assert.Equal(t, "second", certificates[1].Arn)
}

func TestTargetPortRemainsUnsetWhenAWSOmitsIt(t *testing.T) {
	client := &stubELBV2ResourceClient{targetHealth: &elasticloadbalancingv2.DescribeTargetHealthOutput{
		TargetHealthDescriptions: []elbv2types.TargetHealthDescription{
			{Target: &elbv2types.TargetDescription{Id: aws.String("instance-id")}},
			{Target: nil},
		},
	}}

	targets, err := targetsForTargetGroupV2(context.Background(), client, elbv2types.TargetGroup{
		TargetGroupArn: aws.String("arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/example/id"),
		TargetType:     elbv2types.TargetTypeEnumInstance,
	})

	require.ErrorContains(t, err, "target without an ID")
	require.Len(t, targets, 1)
	assert.Nil(t, targets[0].Port)
	assert.Equal(t, "arn:aws:ec2:us-east-1:123456789012:instance/instance-id", aws.ToString(targets[0].Arn))
}

func TestTargetIsRetainedWhenARNConstructionFails(t *testing.T) {
	t.Parallel()

	client := &stubELBV2ResourceClient{targetHealth: &elasticloadbalancingv2.DescribeTargetHealthOutput{
		TargetHealthDescriptions: []elbv2types.TargetHealthDescription{{
			Target: &elbv2types.TargetDescription{Id: aws.String("instance-id")},
		}},
	}}

	targets, err := targetsForTargetGroupV2(context.Background(), client, elbv2types.TargetGroup{
		TargetGroupArn: aws.String("not-an-arn"),
		TargetType:     elbv2types.TargetTypeEnumInstance,
	})

	require.ErrorContains(t, err, "cannot identify instance target")
	require.Len(t, targets, 1)
	assert.Equal(t, "instance-id", targets[0].Id)
	assert.Nil(t, targets[0].Arn)
}

func TestTargetResourceARNPreservesCanonicalAWSResourceIDs(t *testing.T) {
	t.Parallel()

	instanceTarget := &loadbalancerfern.Target{Id: "i-0123456789abcdef0", Type: loadbalancerfern.TargetTypeInstance}
	targetARN, err := targetResourceARN(elbv2types.TargetGroup{
		TargetGroupArn: aws.String("arn:aws-us-gov:elasticloadbalancing:us-gov-west-1:123456789012:targetgroup/example/id"),
	}, instanceTarget)
	require.NoError(t, err)
	assert.Equal(t, "arn:aws-us-gov:ec2:us-gov-west-1:123456789012:instance/i-0123456789abcdef0", aws.ToString(targetARN))

	lambdaARN := "arn:aws:lambda:us-east-1:123456789012:function:processor"
	lambdaTarget := &loadbalancerfern.Target{Id: lambdaARN, Type: loadbalancerfern.TargetTypeLambda}
	targetARN, err = targetResourceARN(elbv2types.TargetGroup{}, lambdaTarget)
	require.NoError(t, err)
	assert.Equal(t, lambdaARN, aws.ToString(targetARN))
}

func TestTargetGroupIsRetainedWhenTargetHealthIsUnavailable(t *testing.T) {
	t.Parallel()

	client := &stubELBV2ResourceClient{
		targetGroupOutput: &elasticloadbalancingv2.DescribeTargetGroupsOutput{TargetGroups: []elbv2types.TargetGroup{{
			TargetGroupArn:  aws.String("arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/example/id"),
			TargetGroupName: aws.String("example"),
		}}},
		targetHealthErr: errors.New("target health denied"),
	}
	lbARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example/id"

	targetGroups, errs := targetGroupForLoadBalancerV2(context.Background(), client, &lbARN, "us-east-1", nil)

	require.Len(t, errs, 1)
	require.Contains(t, errs[0], "target health denied")
	require.Len(t, targetGroups, 1)
	assert.Equal(t,
		"arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/example/id",
		targetGroups[0].Identification.Arn,
	)
	assert.Nil(t, targetGroups[0].Resources)
}

func TestListenerDefaultForwardTargets(t *testing.T) {
	first := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/first/123"
	second := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/second/456"
	client := &stubELBV2ResourceClient{listenerOutput: &elasticloadbalancingv2.DescribeListenersOutput{
		Listeners: []elbv2types.Listener{{
			ListenerArn: aws.String("listener"),
			DefaultActions: []elbv2types.Action{
				{Type: elbv2types.ActionTypeEnumAuthenticateOidc},
				{Type: elbv2types.ActionTypeEnumForward, TargetGroupArn: aws.String(first),
					ForwardConfig: &elbv2types.ForwardActionConfig{TargetGroups: []elbv2types.TargetGroupTuple{
						{TargetGroupArn: aws.String(first), Weight: aws.Int32(100)},
						{TargetGroupArn: aws.String(second), Weight: aws.Int32(0)},
						{TargetGroupArn: aws.String("invalid")},
					}}},
			},
		}},
	}}
	listeners, errs := listenersForLoadBalancerV2(context.Background(), client, aws.String("load-balancer"))
	require.Len(t, errs, 1)
	require.Len(t, listeners, 1)
	targets := listeners[0].DefaultForwardTargetGroups
	require.Len(t, targets, 2)
	assert.Equal(t, first, targets[0].Arn)
	assert.Equal(t, 100, aws.ToInt(targets[0].Weight))
	assert.Equal(t, second, targets[1].Arn)
	require.NotNil(t, targets[1].Weight)
	assert.Zero(t, *targets[1].Weight)
}

func TestDefaultForwardTargetWithoutWeightedConfiguration(t *testing.T) {
	groupARN := "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/example/123"
	targets, errs := defaultForwardTargetGroups([]elbv2types.Action{
		{Type: elbv2types.ActionTypeEnumRedirect, TargetGroupArn: aws.String(groupARN)},
		{Type: elbv2types.ActionTypeEnumForward, TargetGroupArn: aws.String(groupARN)},
		{Type: elbv2types.ActionTypeEnumForward},
	})
	require.Len(t, errs, 1)
	require.Len(t, targets, 1)
	assert.Equal(t, groupARN, targets[0].Arn)
	assert.Nil(t, targets[0].Weight)
}

type targetNetworkStub struct {
	local     bool
	lookupErr error
	vpcs      []string
}

func (s *targetNetworkStub) Resolve(_ context.Context, address, vpc, instance string) (*common.IpAddressNetworkContext, []error) {
	s.vpcs = append(s.vpcs, vpc)
	result := &common.IpAddressNetworkContext{IpAddress: address}
	if s.lookupErr != nil {
		return result, []error{s.lookupErr}
	}
	if s.local && vpc != "" {
		result.Vpc = &common.VpcReference{Id: vpc}
	}
	if vpc == "" {
		result.CandidateVpcs = []*common.VpcReference{{Id: "vpc-remote"}}
	}
	return result, nil
}

func TestIPTargetUsesItsOwnNetworkEvidence(t *testing.T) {
	for _, tc := range []struct {
		name  string
		local bool
		err   error
	}{
		{"local", true, nil}, {"remote", false, nil}, {"denied", false, errors.New("AccessDenied")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &stubELBV2ResourceClient{
				targetGroupOutput: &elasticloadbalancingv2.DescribeTargetGroupsOutput{TargetGroups: []elbv2types.TargetGroup{{
					TargetGroupArn: aws.String("arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/example/id"),
					VpcId:          aws.String("vpc-local"), TargetType: elbv2types.TargetTypeEnumIp,
				}}},
				targetHealth: &elasticloadbalancingv2.DescribeTargetHealthOutput{TargetHealthDescriptions: []elbv2types.TargetHealthDescription{{Target: &elbv2types.TargetDescription{Id: aws.String("10.0.0.7")}}}},
			}
			resolver := &targetNetworkStub{local: tc.local, lookupErr: tc.err}
			groups, errs := targetGroupForLoadBalancerV2(context.Background(), client, aws.String("load-balancer"), "us-east-1", resolver)
			require.Len(t, groups, 1)
			require.Len(t, groups[0].Resources.Targets, 1)
			target := groups[0].Resources.Targets[0]
			require.Equal(t, "10.0.0.7", target.Id)
			if tc.err != nil {
				require.Len(t, errs, 1)
				require.Nil(t, target.NetworkContext.Vpc)
				require.Equal(t, []string{"vpc-local"}, resolver.vpcs)
			} else if tc.local {
				require.Empty(t, errs)
				require.Equal(t, "vpc-local", target.NetworkContext.Vpc.Id)
			} else {
				require.Empty(t, errs)
				require.Nil(t, target.NetworkContext.Vpc)
				require.Equal(t, "vpc-remote", target.NetworkContext.CandidateVpcs[0].Id)
				require.Equal(t, []string{"vpc-local", ""}, resolver.vpcs)
			}
		})
	}
}
