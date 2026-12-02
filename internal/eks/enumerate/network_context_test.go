package eks

import (
	"context"
	"testing"

	"github.com/Method-Security/methodaws/generated/go/common"
	eksfern "github.com/Method-Security/methodaws/generated/go/eks"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type networkContextStub struct{ constraints [][3]string }

func (s *networkContextStub) Resolve(_ context.Context, address, vpc, instance string) (*common.IpAddressNetworkContext, []error) {
	s.constraints = append(s.constraints, [3]string{address, vpc, instance})
	return &common.IpAddressNetworkContext{IpAddress: address}, nil
}

func TestNodeProviderIdentityIsPreserved(t *testing.T) {
	node := &v1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node", UID: "node-uid"}, Spec: v1.NodeSpec{ProviderID: "aws:///us-east-1a/i-123"}}
	converted := convertNodeToFern(node, "us-east-1")
	require.Equal(t, node.Spec.ProviderID, *converted.Configuration.ProviderId)
	require.Equal(t, "i-123", nodeInstanceID(*converted.Configuration.ProviderId))
	for _, value := range []string{"", "node.example.com", "aws:///us-east-1a/mi-hybrid", "aws:///i-123", "other:///us-east-1a/i-123"} {
		require.Empty(t, nodeInstanceID(value))
	}
	resolver := &networkContextStub{}
	_, errs := addressNetworkContexts(context.Background(), resolver, []string{"10.0.0.7", "10.0.0.7"}, nodeInstanceID(node.Spec.ProviderID))
	require.Empty(t, errs)
	require.Equal(t, [][3]string{{"10.0.0.7", "", "i-123"}}, resolver.constraints)
}

func TestServiceNetworksDoNotInferClusterVPC(t *testing.T) {
	resolver := &networkContextStub{}
	resources := &eksfern.KubernetesServiceResourceInfo{
		ClusterIpAddress:      aws.String("10.100.0.1"),
		ExternalIpAddresses:   []string{"10.0.0.7"},
		LoadBalancerEndpoints: []*eksfern.ServiceEndpoint{{IpAddress: aws.String("10.0.0.8"), ResolvedIpAddresses: []string{"10.0.0.8", "10.0.0.9"}}},
	}
	errs := serviceNetworkContexts(context.Background(), resolver, resources)
	require.Empty(t, errs)
	require.Equal(t, [][3]string{{"10.0.0.7", "", ""}, {"10.0.0.8", "", ""}, {"10.0.0.9", "", ""}}, resolver.constraints)
	require.Len(t, resources.LoadBalancerEndpoints[0].IpAddressNetworkContexts, 2)
}

func TestServicePreservesDualStackClusterAddresses(t *testing.T) {
	service := &v1.Service{ObjectMeta: metav1.ObjectMeta{Name: "service", Namespace: "default", UID: "service-uid"}, Spec: v1.ServiceSpec{
		Type: v1.ServiceTypeNodePort, ClusterIP: "10.100.0.1", ClusterIPs: []string{"10.100.0.1", "fd00::1"},
	}}
	converted := convertServiceToFern(service, "us-east-1")
	require.Equal(t, service.Spec.ClusterIPs, converted.Resources.ClusterIpAddresses)
	require.Equal(t, service.Spec.ClusterIP, *converted.Resources.ClusterIpAddress)
	service.Spec.ClusterIP = "None"
	service.Spec.ClusterIPs = []string{"None"}
	converted = convertServiceToFern(service, "us-east-1")
	require.Nil(t, converted.Resources.ClusterIpAddress)
	require.Empty(t, converted.Resources.ClusterIpAddresses)
}
