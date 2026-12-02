package networkreferences

import (
	"context"
	"fmt"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/stretchr/testify/require"
)

type addressStub struct {
	stub
	inputs []*ec2.DescribeNetworkInterfacesInput
	pages  []*ec2.DescribeNetworkInterfacesOutput
	failAt int
}

func (s *addressStub) DescribeNetworkInterfaces(_ context.Context, input *ec2.DescribeNetworkInterfacesInput, _ ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error) {
	s.inputs = append(s.inputs, input)
	if s.failAt == len(s.inputs) {
		return nil, fmt.Errorf("AccessDenied")
	}
	page := s.pages[0]
	s.pages = s.pages[1:]
	return page, nil
}

func TestAddressScopeRequiresSourceContext(t *testing.T) {
	for _, tc := range []struct {
		name, vpc, instance string
		confirmed           bool
	}{
		{"unconstrained", "", "", false},
		{"local target", "vpc-a", "", true},
		{"source node", "", "i-node", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := &addressStub{stub: stub{ownerID: "210987654321"}, pages: []*ec2.DescribeNetworkInterfacesOutput{{NetworkInterfaces: []types.NetworkInterface{{VpcId: aws.String("vpc-a"), SubnetId: aws.String("subnet-a")}}}}}
			resolver := NewAddressResolver(client, "us-east-1")
			result, errs := resolver.Resolve(context.Background(), "10.0.0.7", tc.vpc, tc.instance)
			require.Empty(t, errs)
			if tc.confirmed {
				require.NotNil(t, result.Vpc)
				require.Equal(t, "arn:aws:ec2:us-east-1:210987654321:vpc/vpc-a", result.Vpc.Arn)
				require.Len(t, result.Vpc.Subnets, 1)
				require.Empty(t, result.CandidateVpcs)
			} else {
				require.Nil(t, result.Vpc)
				require.Len(t, result.CandidateVpcs, 1)
			}
			filters := map[string][]string{}
			for _, filter := range client.inputs[0].Filters {
				filters[*filter.Name] = filter.Values
			}
			require.Equal(t, []string{"10.0.0.7"}, filters["addresses.private-ip-address"])
			if tc.vpc != "" {
				require.Equal(t, []string{tc.vpc}, filters["vpc-id"])
			}
			if tc.instance != "" {
				require.Equal(t, []string{tc.instance}, filters["attachment.instance-id"])
			}
			_, errs = resolver.Resolve(context.Background(), "10.0.0.7", tc.vpc, tc.instance)
			require.Empty(t, errs)
			require.Len(t, client.inputs, 1)
		})
	}
}

func TestAddressCandidatesIncludeAllPagesWithoutChoosingScope(t *testing.T) {
	client := &addressStub{stub: stub{ownerID: "210987654321"}, pages: []*ec2.DescribeNetworkInterfacesOutput{
		{NetworkInterfaces: []types.NetworkInterface{{VpcId: aws.String("vpc-a")}}, NextToken: aws.String("page2")},
		{NetworkInterfaces: []types.NetworkInterface{{VpcId: aws.String("vpc-b")}}},
	}}
	result, errs := NewAddressResolver(client, "us-east-1").Resolve(context.Background(), "10.0.0.7", "", "")
	require.Empty(t, errs)
	require.Nil(t, result.Vpc)
	require.Len(t, result.CandidateVpcs, 2)
	require.Equal(t, "page2", aws.ToString(client.inputs[1].NextToken))
}

func TestIncompleteAddressLookupDoesNotConfirmScope(t *testing.T) {
	client := &addressStub{stub: stub{ownerID: "210987654321"}, failAt: 2, pages: []*ec2.DescribeNetworkInterfacesOutput{
		{NetworkInterfaces: []types.NetworkInterface{{VpcId: aws.String("vpc-a")}}, NextToken: aws.String("page2")},
	}}
	result, errs := NewAddressResolver(client, "us-east-1").Resolve(context.Background(), "10.0.0.7", "", "i-node")
	require.Len(t, errs, 1)
	require.Nil(t, result.Vpc)
	require.Len(t, result.CandidateVpcs, 1)
}

func TestAddressLookupSkipsPublicAndHostLocalAddresses(t *testing.T) {
	client := &addressStub{}
	resolver := NewAddressResolver(client, "us-east-1")
	for _, address := range []string{"8.8.8.8", "2606:4700:4700::1111", "127.0.0.1", "169.254.1.1", "fe80::1", "::1", "0.0.0.0"} {
		result, errs := resolver.Resolve(context.Background(), address, "vpc-a", "")
		require.Empty(t, errs)
		require.Nil(t, result.Vpc)
		require.Empty(t, result.CandidateVpcs)
	}
	require.Empty(t, client.inputs)
}

func TestAddressLookupSupportsPrivateIPv6AndSharedIPv4(t *testing.T) {
	for _, tc := range []struct{ address, filter string }{
		{"fd00::7", "ipv6-addresses.ipv6-address"},
		{"100.64.0.7", "addresses.private-ip-address"},
	} {
		t.Run(tc.address, func(t *testing.T) {
			client := &addressStub{pages: []*ec2.DescribeNetworkInterfacesOutput{{}}}
			result, errs := NewAddressResolver(client, "us-east-1").Resolve(context.Background(), tc.address, "vpc-a", "")
			require.Empty(t, errs)
			require.Nil(t, result.Vpc)
			require.Equal(t, tc.filter, aws.ToString(client.inputs[0].Filters[0].Name))
		})
	}
}

func TestAddressCacheSeparatesSourceNetworks(t *testing.T) {
	client := &addressStub{stub: stub{ownerID: "210987654321"}, pages: []*ec2.DescribeNetworkInterfacesOutput{
		{NetworkInterfaces: []types.NetworkInterface{{VpcId: aws.String("vpc-a")}}},
		{NetworkInterfaces: []types.NetworkInterface{{VpcId: aws.String("vpc-b")}}},
	}}
	resolver := NewAddressResolver(client, "us-east-1")
	a, errs := resolver.Resolve(context.Background(), "10.0.0.7", "vpc-a", "")
	require.Empty(t, errs)
	b, errs := resolver.Resolve(context.Background(), "10.0.0.7", "vpc-b", "")
	require.Empty(t, errs)
	require.NotEqual(t, a.Vpc.Arn, b.Vpc.Arn)
}
