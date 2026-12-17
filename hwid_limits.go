package main

import (
	"database/sql"
	"fmt"
)

// Resolve limits for writes using the requesting admin's role just as Python
// does; the user's own raw setting remains nullable in storage.
func validateUserHWIDWrite(tx *sql.Tx, adminID, userID int64, creating bool, rawLimit *int) (*int, int, error) {
	var globalRaw, roleRaw []byte
	var owner bool
	err := tx.QueryRow(`SELECT s.hwid,ar.hwid,ar.is_owner FROM admins a JOIN admin_roles ar ON ar.id=a.role_id CROSS JOIN settings s WHERE a.id=$1 ORDER BY s.id LIMIT 1`, adminID).Scan(&globalRaw, &roleRaw, &owner)
	if err != nil {
		return nil, 503, err
	}
	_, policy, err := resolveHWIDPolicy(globalRaw, roleRaw)
	if err != nil {
		return nil, 503, err
	}
	effective := rawLimit
	if effective == nil && policy != nil && policy.Enabled && policy.Fallback != nil {
		v := int(*policy.Fallback)
		effective = &v
	}
	if effective != nil {
		if !creating && *effective > 0 {
			var count int
			if err = tx.QueryRow("SELECT count(*) FROM user_hwids WHERE user_id=$1", userID).Scan(&count); err != nil {
				return nil, 503, err
			}
			if count > *effective {
				return nil, 400, fmt.Errorf("Cannot lower HWID limit below current device count (%d). Remove devices first.", count)
			}
		}
		if !owner && policy != nil {
			if policy.Min != nil && int64(*effective) < *policy.Min {
				return nil, 400, fmt.Errorf("HWID limit cannot be less than %d", *policy.Min)
			}
			if policy.Max != nil && *policy.Max > 0 && (*effective == 0 || int64(*effective) > *policy.Max) {
				return nil, 400, fmt.Errorf("HWID limit cannot exceed %d", *policy.Max)
			}
		}
	}
	return effective, 0, nil
}
