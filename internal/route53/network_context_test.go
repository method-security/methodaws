package route53

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/Method-Security/methodaws/generated/go/common"
	route53fern "github.com/Method-Security/methodaws/generated/go/route53"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/stretchr/testify/require"
)

type zoneContextStub struct {
	err   error
	calls int
}

func (s *zoneContextStub) GetHostedZone(context.Context, *route53.GetHostedZoneInput, ...func(*route53.Options)) (*route53.GetHostedZoneOutput, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return &route53.GetHostedZoneOutput{VPCs: []types.VPC{
		{VPCId: aws.String("vpc-a"), VPCRegion: types.VPCRegionUsEast1},
		{VPCId: aws.String("vpc-b"), VPCRegion: types.VPCRegionUsWest2},
	}}, nil
}

type zoneResolverStub struct {
	region    string
	addresses []string
}

func (s *zoneResolverStub) Vpc(_ context.Context, id string, _ []string) (*common.VpcReference, []error) {
	return &common.VpcReference{Id: id, Region: s.region, Arn: "arn:" + s.region + ":" + id}, nil
}
func (s *zoneResolverStub) Resolve(ctx context.Context, address, vpc, _ string) (*common.IpAddressNetworkContext, []error) {
	s.addresses = append(s.addresses, address)
	reference, _ := s.Vpc(ctx, vpc, nil)
	return &common.IpAddressNetworkContext{IpAddress: address, Vpc: reference}, nil
}

func TestZoneAssociationsNeverBecomeRecordIPScope(t *testing.T) {
	zone := &route53fern.EnrichedHostedZone{
		Identification: &route53fern.HostedZoneIdentificationInfo{Id: "zone"},
		Configuration:  &route53fern.HostedZoneConfigurationInfo{HostedZone: &route53fern.HostedZone{PrivateZone: true}},
		Resources: &route53fern.HostedZoneResourceInfo{RecordSets: []*route53fern.ResourceRecordSet{
			{Name: "host.example.com", Type: route53fern.RecordTypeA, ResourceRecords: []*route53fern.ResourceRecord{{Value: "10.0.0.7"}}},
			{Name: "host.example.com", Type: route53fern.RecordTypeAaaa, ResourceRecords: []*route53fern.ResourceRecord{{Value: "fd00::7"}}},
			{Name: "example.com", Type: route53fern.RecordTypeTxt, ResourceRecords: []*route53fern.ResourceRecord{{Value: "not an IP"}}},
		}},
	}
	resolvers := map[string]*zoneResolverStub{}
	errs := addZoneNetworkContext(context.Background(), &zoneContextStub{}, zone, func(region string) zoneNetworkResolver {
		resolver := &zoneResolverStub{region: region}
		resolvers[region] = resolver
		return resolver
	})
	require.Empty(t, errs)
	require.Len(t, zone.Resources.AssociatedVpcs, 2)
	for _, record := range zone.Resources.RecordSets[:2] {
		network := record.ResourceRecords[0].NetworkContext
		require.Nil(t, network.Vpc)
		require.Len(t, network.CandidateVpcs, 2)
	}
	require.Nil(t, zone.Resources.RecordSets[2].ResourceRecords[0].NetworkContext)
	require.Equal(t, []string{"10.0.0.7", "fd00::7"}, resolvers["us-west-2"].addresses)
}

func TestZoneAssociationFailureKeepsRecords(t *testing.T) {
	zone := &route53fern.EnrichedHostedZone{
		Identification: &route53fern.HostedZoneIdentificationInfo{Id: "zone"},
		Configuration:  &route53fern.HostedZoneConfigurationInfo{HostedZone: &route53fern.HostedZone{PrivateZone: true}},
		Resources:      &route53fern.HostedZoneResourceInfo{RecordSets: []*route53fern.ResourceRecordSet{{Name: "host.example.com"}}},
	}
	client := &zoneContextStub{err: fmt.Errorf("AccessDenied")}
	errs := addZoneNetworkContext(context.Background(), client, zone, nil)
	require.Len(t, errs, 1)
	require.Len(t, zone.Resources.RecordSets, 1)
	require.Nil(t, zone.Resources.AssociatedVpcs)
	zone.Configuration.HostedZone.PrivateZone = false
	require.Empty(t, addZoneNetworkContext(context.Background(), client, zone, nil))
	require.Equal(t, 1, client.calls)
}

func TestEmptyZoneKeepsRequiredRecordList(t *testing.T) {
	zone := &route53fern.EnrichedHostedZone{
		Identification: &route53fern.HostedZoneIdentificationInfo{Id: "zone"},
		Configuration:  &route53fern.HostedZoneConfigurationInfo{HostedZone: &route53fern.HostedZone{PrivateZone: true}},
	}
	errs := addZoneNetworkContext(context.Background(), &zoneContextStub{}, zone, func(region string) zoneNetworkResolver {
		return &zoneResolverStub{region: region}
	})
	require.Empty(t, errs)
	data, err := json.Marshal(zone.Resources)
	require.NoError(t, err)
	var serialized map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &serialized))
	require.JSONEq(t, "[]", string(serialized["recordSets"]))
	require.Len(t, zone.Resources.AssociatedVpcs, 2)
}
