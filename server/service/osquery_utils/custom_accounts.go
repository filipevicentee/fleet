package osquery_utils

import "fmt"

// customUsersQuery is hooked into Fleet's question for a device's local accounts (usersQuery
// in queries.go), and answers the same columns. Fleet names one group per account, which does
// not tell the administrators:
//   - Windows: the agent reads accounts and their group only every 30 minutes, so a change
//     showed up late. Who is in which group (user_groups) is read when asked.
//   - Mac: that group is "staff" for everyone, administrator or not.
//
// So the group of an administrator is always "Administrators" (Windows, whatever its
// language) or "admin" (Mac), and never of anyone else. Every other group stays Fleet's.
func customUsersQuery(fleetQuery string) string {
	return fmt.Sprintf(`WITH fleet_users AS (%s),
 os AS (SELECT CASE platform WHEN 'windows' THEN 544 WHEN 'darwin' THEN 80 END AS admin_gid FROM os_version),
 admins AS (SELECT uid FROM user_groups WHERE gid = (SELECT admin_gid FROM os))
 SELECT uid, uuid, username, type, CASE
  WHEN uid IN (SELECT uid FROM admins) THEN CASE (SELECT admin_gid FROM os) WHEN 544 THEN 'Administrators' ELSE 'admin' END
  WHEN groupname = (SELECT groupname FROM groups WHERE gid = 544 AND gid = (SELECT admin_gid FROM os)) AND EXISTS (SELECT 1 FROM user_groups)
   THEN COALESCE((SELECT g.groupname FROM user_groups ug JOIN groups g ON g.gid = ug.gid WHERE ug.uid = fleet_users.uid ORDER BY g.gid LIMIT 1), '')
  ELSE groupname END AS groupname, shell
 FROM fleet_users`, fleetQuery)
}
