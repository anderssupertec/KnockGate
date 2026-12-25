package policy

import "context"

type Repository interface {
	GetPolicy(context.Context, uint32, string) (AccessPolicy, error)
	SetPolicy(context.Context, AccessPolicy) error
	DeletePolicy(context.Context, uint32, string) error
}

type EvaluationRepository interface {
	LoadEvaluationSnapshot(context.Context, uint32, string) (EvaluationSnapshot, error)
}
