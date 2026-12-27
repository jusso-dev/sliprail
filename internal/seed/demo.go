package seed

import (
	"context"
	"fmt"

	"github.com/jusso-dev/sliprail/internal/auth"
	"github.com/jusso-dev/sliprail/internal/broker"
	"github.com/jusso-dev/sliprail/internal/config"
	"github.com/jusso-dev/sliprail/internal/pam"
)

// DemoSSHPassword is the default vaulted credential injected into the demo SSH target.
const DemoSSHPassword = "sliprail-demo-ssh"

// SeedDemoEstate populates realistic Australian targets and vaulted credentials when DemoMode is active
// and the target inventory is empty.
func SeedDemoEstate(ctx context.Context, cfg *config.Config, authSvc *auth.Service, credBroker *broker.Broker, pamSvc *pam.Service) error {
	if cfg == nil || !cfg.DemoMode {
		return nil
	}

	existing, err := pamSvc.ListTargets(ctx)
	if err != nil {
		return fmt.Errorf("check existing targets: %w", err)
	}
	if len(existing) > 0 {
		return nil
	}

	users, err := authSvc.ListUsers(ctx)
	if err != nil {
		return err
	}
	var admin *auth.User
	for i := range users {
		if users[i].Role == auth.RoleAdmin && users[i].Enabled {
			admin = &users[i]
			break
		}
	}
	if admin == nil {
		return fmt.Errorf("seed demo estate: no enabled administrator user found")
	}
	actor := broker.ActorContext{
		UserID: admin.ID,
		Email:  admin.Email,
		Role:   "admin",
	}

	// Reuse existing demo credentials by name so restarting after deleting targets remains idempotent.
	existingCreds, err := credBroker.List(ctx)
	if err != nil {
		return fmt.Errorf("check existing demo credentials: %w", err)
	}
	credByName := make(map[string]broker.CredentialMetadata, len(existingCreds))
	for _, c := range existingCreds {
		credByName[c.Name] = c
	}
	ensureCred := func(in broker.CreateInput) (broker.CredentialMetadata, error) {
		if found, ok := credByName[in.Name]; ok {
			return found, nil
		}
		created, cErr := credBroker.Create(ctx, actor, in)
		if cErr != nil {
			return broker.CredentialMetadata{}, cErr
		}
		credByName[created.Name] = created
		return created, nil
	}

	sshCred, err := ensureCred(broker.CreateInput{
		Name:        "syd-bastion-demo-ssh",
		Provider:    broker.ProviderLocal,
		Kind:        broker.KindSSHPassword,
		Username:    "opsadmin",
		Password:    DemoSSHPassword,
		Description: "Password for the demo SSH server.",
	})
	if err != nil {
		return fmt.Errorf("seed demo ssh credential: %w", err)
	}

	rdpCred, err := ensureCred(broker.CreateInput{
		Name:        "win-syd-dc01-rdp-vault",
		Provider:    broker.ProviderLocal,
		Kind:        broker.KindRDPPassword,
		Username:    "rdp-tier0-admin",
		Domain:      "ACME",
		Password:    "DemoVaultedRDP!2026",
		Description: "Password for the example domain controller.",
	})
	if err != nil {
		return fmt.Errorf("seed demo rdp credential: %w", err)
	}

	// Register sample external Keyring and Azure Key Vault references to demonstrate pluggable brokering.
	_, _ = ensureCred(broker.CreateInput{
		Name:        "keyring-prod-ed25519",
		Provider:    broker.ProviderKeyring,
		Kind:        broker.KindSSHPrivateKey,
		Username:    "syd-sre",
		ExternalRef: "https://kv-acme-prod-au.vault.azure.net/secrets/syd-prod-ssh-key",
		Description: "Example of a key kept in Keyring.",
	})
	_, _ = ensureCred(broker.CreateInput{
		Name:        "akv-sql-jump-rdp",
		Provider:    broker.ProviderAzureKeyVault,
		Kind:        broker.KindRDPPassword,
		Username:    "sqladmin",
		ExternalRef: "https://kv-acme-prod-au.vault.azure.net/secrets/sql-jump-rdp",
		Description: "Example of a password kept in Azure Key Vault.",
	})

	boolPtr := func(b bool) *bool { return &b }

	demoTargets := []pam.TargetInput{
		{
			Name:               "syd-prod-bastion-01",
			Protocol:           pam.ProtocolSSH,
			Hostname:           cfg.DemoSSHHost,
			Port:               cfg.DemoSSHPort,
			Description:        "Working demo SSH server. Request access, connect in the browser, then play back the recording.",
			Environment:        pam.EnvProduction,
			EAMTier:            0,
			NetworkPath:        pam.NetworkPathBlakTail,
			BlakTailNode:       "syd-bastion-01.acme.blaktail",
			BlakTailTags:       []string{"tier0", "syd-prod", "ssh-bastion"},
			CredentialID:       sshCred.ID,
			MaxDurationMinutes: 30,
			RequireApproval:    boolPtr(true),
			RequireTicket:      boolPtr(true),
			Tags:               []string{"sydney", "essential-eight", "demo-live"},
		},
		{
			Name:               "syd-staging-app-02",
			Protocol:           pam.ProtocolSSH,
			Hostname:           cfg.DemoSSHHost,
			Port:               cfg.DemoSSHPort,
			Description:        "The same demo server as a staging host. It does not ask for a change ticket.",
			Environment:        pam.EnvStaging,
			EAMTier:            1,
			NetworkPath:        pam.NetworkPathDirect,
			CredentialID:       sshCred.ID,
			MaxDurationMinutes: 60,
			RequireApproval:    boolPtr(true),
			RequireTicket:      boolPtr(false),
			Tags:               []string{"sydney", "linux", "demo-live"},
		},
		{
			Name:               "win-syd-dc01",
			Protocol:           pam.ProtocolRDP,
			Hostname:           "win-syd-dc01.corp.blaktail",
			Port:               3389,
			Description:        "Example Windows domain controller that needs two approvers. There is no real server behind it.",
			Environment:        pam.EnvProduction,
			EAMTier:            0,
			NetworkPath:        pam.NetworkPathBlakTail,
			BlakTailNode:       "win-syd-dc01.acme.blaktail",
			BlakTailTags:       []string{"tier0", "windows-ad"},
			CredentialID:       rdpCred.ID,
			MaxDurationMinutes: 30,
			RequireApproval:    boolPtr(true),
			ApprovalsRequired:  2,
			AllowBreakGlass:    boolPtr(true),
			RequireTicket:      boolPtr(true),
			Tags:               []string{"windows", "active-directory", "rdp", "four-eyes"},
		},
		{
			Name:               "syd-aks-payments",
			Protocol:           pam.ProtocolKubernetes,
			Hostname:           "syd-aks-payments.australiasoutheast.azmk8s.io",
			Port:               443,
			Description:        "Example Kubernetes cluster. Add a token to use kubectl through Sliprail.",
			Environment:        pam.EnvProduction,
			EAMTier:            1,
			NetworkPath:        pam.NetworkPathBlakTail,
			BlakTailNode:       "aks-gw-syd.acme.blaktail",
			MaxDurationMinutes: 60,
			RequireApproval:    boolPtr(true),
			RequireTicket:      boolPtr(false),
			Tags:               []string{"kubernetes", "aks", "sydney"},
			Metadata: map[string]string{
				"namespace":         "payments",
				"impersonate_group": "sliprail-k8s-operators",
				"region":            "australiaeast",
			},
		},
		{
			Name:               "au-sovereign-aws-prod",
			Protocol:           pam.ProtocolCloudCLI,
			Hostname:           "sts.ap-southeast-2.amazonaws.com",
			Port:               443,
			Description:        "Example AWS role. Sliprail records the approval, but does not connect to AWS.",
			Environment:        pam.EnvProduction,
			EAMTier:            0,
			NetworkPath:        pam.NetworkPathDirect,
			MaxDurationMinutes: 30,
			RequireApproval:    boolPtr(true),
			RequireTicket:      boolPtr(true),
			Tags:               []string{"aws", "ap-southeast-2", "cloud-cli"},
			Metadata: map[string]string{
				"cloud_provider": "aws",
				"region":         "ap-southeast-2",
				"role_arn":       "arn:aws:iam::123456789012:role/SliprailJITAdmin",
			},
		},
	}

	for _, t := range demoTargets {
		if _, err := pamSvc.CreateTarget(ctx, admin, "127.0.0.1", t); err != nil {
			return fmt.Errorf("seed demo target %s: %w", t.Name, err)
		}
	}
	return nil
}
