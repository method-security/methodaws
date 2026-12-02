package eks

import (
	"context"
	"testing"

	ec2fern "github.com/Method-Security/methodaws/generated/go/ec2"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

type nodeInstanceStub struct {
	ids      []string
	instance *ec2fern.Ec2Instance
	errors   []string
}

func (s *nodeInstanceStub) Resolve(_ context.Context, id string) (*ec2fern.Ec2Instance, []string) {
	s.ids = append(s.ids, id)
	return s.instance, s.errors
}

func TestNodeInstanceUsesProviderIdentityNotIPAddress(t *testing.T) {
	node := convertNodeToFern(&v1.Node{
		ObjectMeta: metav1.ObjectMeta{Name: "node", UID: "node-uid"},
		Spec:       v1.NodeSpec{ProviderID: "aws:///us-east-1a/i-0123456789abcdef0"},
		Status:     v1.NodeStatus{Addresses: []v1.NodeAddress{{Type: v1.NodeInternalIP, Address: "10.0.0.7"}}},
	}, "us-east-1")
	instance := &ec2fern.Ec2Instance{Configuration: &ec2fern.Ec2InstanceConfigurationInfo{Placement: &ec2fern.Placement{AvailabilityZone: aws.String("us-east-1a")}}}
	resolver := &nodeInstanceStub{instance: instance}
	require.Empty(t, addNodeInstance(context.Background(), resolver, node))
	require.Equal(t, []string{"i-0123456789abcdef0"}, resolver.ids)
	require.Same(t, instance, node.Resources.Ec2Instance)
	require.Equal(t, []string{"10.0.0.7"}, node.Resources.IpAddresses)
	require.Equal(t, "aws:///us-east-1a/i-0123456789abcdef0", *node.Configuration.ProviderId)
}

func TestNodeWithoutEC2ProviderIdentityIsNotLookedUp(t *testing.T) {
	for _, provider := range []string{"", "onprem://node", "aws:///us-east-1a/mi-0123456789abcdef0", "aws:///12345678-1234-1234-1234-123456789abc"} {
		node := convertNodeToFern(&v1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node", UID: "uid"}, Spec: v1.NodeSpec{ProviderID: provider}}, "us-east-1")
		resolver := &nodeInstanceStub{}
		require.Empty(t, addNodeInstance(context.Background(), resolver, node))
		require.Empty(t, resolver.ids)
		require.Nil(t, node.Resources.Ec2Instance)
	}
}

func TestNodeIsPreservedWhenInstanceIsUnavailableOrMismatched(t *testing.T) {
	for _, resolver := range []*nodeInstanceStub{
		{errors: []string{"AccessDenied"}},
		{instance: &ec2fern.Ec2Instance{Configuration: &ec2fern.Ec2InstanceConfigurationInfo{Placement: &ec2fern.Placement{AvailabilityZone: aws.String("us-west-2a")}}}},
	} {
		node := convertNodeToFern(&v1.Node{ObjectMeta: metav1.ObjectMeta{Name: "node", UID: "uid"}, Spec: v1.NodeSpec{ProviderID: "aws:///us-east-1a/i-0123456789abcdef0"}}, "us-east-1")
		require.NotEmpty(t, addNodeInstance(context.Background(), resolver, node))
		require.Nil(t, node.Resources.Ec2Instance)
		require.Equal(t, "node", node.Identification.Name)
	}
}
