package admin

const (
	PermRead                = "read"
	PermManageApplications  = "manage_applications"
	PermManageAPIKeys       = "manage_api_keys"
	PermManageTenants       = "manage_tenants"
	PermManageOperators     = "manage_operators"
	PermManageSessions      = "manage_sessions"
	PermReadSecurityAudit   = "read_security_audit"
	PermReconcileOperations = "reconcile_operations"
)

func HasPermission(role, permission string) bool {
	switch role {
	case "admin":
		return true
	case "operator":
		switch permission {
		case PermRead, PermManageApplications, PermManageAPIKeys, PermReconcileOperations:
			return true
		}
	case "viewer":
		if permission == PermRead {
			return true
		}
	}
	return false
}

func RequirePermission(role, permission string) error {
	if !HasPermission(role, permission) {
		return ErrForbidden
	}
	return nil
}
