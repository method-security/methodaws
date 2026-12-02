package networkreferences

import (
	"context"
	"fmt"
	"net/netip"

	"github.com/Method-Security/methodaws/generated/go/common"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type AddressAPI interface {
	API
	DescribeNetworkInterfaces(context.Context, *ec2.DescribeNetworkInterfacesInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error)
}

type addressResult struct {
	context *common.IpAddressNetworkContext
	errors  []error
}

// AddressResolver retains evidence without treating an unconstrained IP match as ownership.
// One resolver is used per account/region scan, including cached misses and failures.
type AddressResolver struct {
	client   AddressAPI
	networks *Resolver
	cache    map[string]addressResult
}

func NewAddressResolver(client AddressAPI, region string) *AddressResolver {
	return &AddressResolver{client: client, networks: New(client, region), cache: make(map[string]addressResult)}
}

// Resolve confirms scope only with source-instance or local target-VPC context.
// With neither constraint, matching VPCs are candidates, even when only one is visible.
func (r *AddressResolver) Resolve(ctx context.Context, address, vpcID, instanceID string) (*common.IpAddressNetworkContext, []error) {
	result := &common.IpAddressNetworkContext{IpAddress: address}
	ip, err := netip.ParseAddr(address)
	if err != nil {
		return result, []error{fmt.Errorf("invalid IP address %q: %w", address, err)}
	}
	ip = ip.Unmap()
	// Public addresses stay unscoped; loopback/link-local addresses need host/interface context.
	if !ip.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip) {
		return result, nil
	}
	key := ip.String() + "|" + vpcID + "|" + instanceID
	if cached, ok := r.cache[key]; ok {
		copy := *cached.context
		copy.IpAddress = address
		return &copy, cached.errors
	}
	filterName := "addresses.private-ip-address"
	if ip.Is6() {
		filterName = "ipv6-addresses.ipv6-address"
	}
	filters := []types.Filter{{Name: aws.String(filterName), Values: []string{ip.String()}}}
	if vpcID != "" {
		filters = append(filters, types.Filter{Name: aws.String("vpc-id"), Values: []string{vpcID}})
	}
	if instanceID != "" {
		filters = append(filters, types.Filter{Name: aws.String("attachment.instance-id"), Values: []string{instanceID}})
	}
	var errs []error
	byVPC := make(map[string][]string)
	var vpcIDs []string
	paginator := ec2.NewDescribeNetworkInterfacesPaginator(r.client, &ec2.DescribeNetworkInterfacesInput{Filters: filters})
	for paginator.HasMorePages() {
		page, err := paginator.NextPage(ctx)
		if err != nil {
			errs = append(errs, fmt.Errorf("cannot resolve network for IP %s: %w", address, err))
			break
		}
		for _, networkInterface := range page.NetworkInterfaces {
			id := aws.ToString(networkInterface.VpcId)
			if id == "" {
				errs = append(errs, fmt.Errorf("interface matching IP %s has no VPC ID", address))
				continue
			}
			if _, exists := byVPC[id]; !exists {
				vpcIDs = append(vpcIDs, id)
			}
			byVPC[id] = append(byVPC[id], aws.ToString(networkInterface.SubnetId))
		}
	}
	for _, id := range vpcIDs {
		vpc, errors := r.networks.Vpc(ctx, id, byVPC[id])
		errs = append(errs, errors...)
		if vpc != nil {
			result.CandidateVpcs = append(result.CandidateVpcs, vpc)
		}
	}
	if len(errs) == 0 && len(result.CandidateVpcs) == 1 && (vpcID != "" || instanceID != "") {
		result.Vpc = result.CandidateVpcs[0]
		result.CandidateVpcs = nil
	}
	r.cache[key] = addressResult{context: result, errors: errs}
	return result, errs
}
