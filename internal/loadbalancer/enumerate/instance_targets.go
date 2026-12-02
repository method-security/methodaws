package loadbalancer

import (
	"context"
	"fmt"

	ec2fern "github.com/Method-Security/methodaws/generated/go/ec2"
	loadbalancerfern "github.com/Method-Security/methodaws/generated/go/loadbalancer"
)

type targetInstanceResolver interface {
	Resolve(context.Context, string) (*ec2fern.Ec2Instance, []string)
}

func addTargetInstances(ctx context.Context, resolver targetInstanceResolver, targets []*loadbalancerfern.Target) []string {
	var errors []string
	for _, target := range targets {
		if target.Type != loadbalancerfern.TargetTypeInstance {
			continue
		}
		instance, errs := resolver.Resolve(ctx, target.Id)
		errors = append(errors, errs...)
		if instance == nil {
			continue
		}
		if target.Arn != nil && *target.Arn != instance.Identification.Arn {
			errors = append(errors, fmt.Sprintf("Target %s does not match returned instance %s", *target.Arn, instance.Identification.Arn))
			continue
		}
		target.Ec2Instance = instance
	}
	return errors
}
