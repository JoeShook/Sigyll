# Operators and roles

Operators are the people who sign in to the CA's admin app. An Admin manages them on the **Operators** page
(`/admin/operators`); there is no self-registration. How sign-in, second factors and sessions work is in
[SECURITY-ARCHITECTURE.md](../SECURITY-ARCHITECTURE.md#operator-authentication).

## Roles

| Role | What it is for |
|---|---|
| Auditor | Reads everything, changes nothing |
| CaOperator | Issues, renews and revokes certificates, and publishes CRLs |
| Admin | Configures Sigyll and manages operators; also does what a CaOperator does. Does not include key export |
| KeyCustodian | The only role that exports private keys |

An operator can hold several roles. Nobody changes their own roles or resets their own second factor: another Admin
does. A role change ends the operator's open sessions.

## KeyCustodian takes two Admins

An Admin who creates an account, sets its password or resets its second factor could sign in as it. So key export
always takes two of them:

- **A new operator can't be created with KeyCustodian.** Create the account first
- **The Admin who created an account, set its password or reset its second factor can't grant it KeyCustodian.**
  Another Admin must. An Admin stops counting when another Admin sets a new password on the account, unless the
  account has a passkey at that moment, which the first Admin could have added
- **The two Admins must be independent.** If one Admin set up both the Admin who grants and the operator who
  receives, or set up either and is the other, the grant is refused and the message names them. This follows the
  accounts back as far as they go, also when an account in between has been deleted. An Admin who already held
  KeyCustodian when they set up an account is not counted here, since they could export keys anyway
- **A KeyCustodian whose password an Admin sets, or whose second factor an Admin resets, loses the role in the same
  step.** The page says so before the Admin confirms. The rules above apply to getting it back
- Changing your own password, authenticator app or passkeys takes nothing away, and does not change which Admins
  count as having set your account up

Grant KeyCustodian after the new operator has signed in and changed the password they were given: until then the
Admin who created the account knows it.

Each of these is in the audit trail, a refused grant included (`operator.created`, `operator.roles-changed`,
`operator.password-set`, `operator.second-factor-reset`).

## An install with one Admin

The first operator, made when Sigyll is installed, holds Admin and KeyCustodian. While they are the only Admin they

- **can** export keys, create operators, and give them any role but KeyCustodian
- **cannot** make anyone else a KeyCustodian. That takes a second Admin: the first operator creates one, and that
  Admin grants KeyCustodian to the operators the first one created

A sole Admin who does not hold KeyCustodian cannot get it, not through a second Admin account they make either.

The two-Admin rule protects nothing while one person holds both roles. To have key export depend on two people, make a
second person Admin, let them give KeyCustodian to a third, and have the second Admin take it from the first operator.

With two Admins, one resetting the other's sign-in can leave nobody holding KeyCustodian and nobody independent enough
to grant it. **Keep three Admins**, set up by the first operator while they hold KeyCustodian, so one can always give
the role back. Everyone should also keep their recovery codes and a second passkey: signing in with those needs no
reset.

## When nobody can grant KeyCustodian

Whoever controls the deployment can give it to an Admin:

1. Set `Auth:KeyCustodianRecovery:Email` to that Admin's email and restart Sigyll. If nobody holds KeyCustodian, the
   Admin gets it, and the audit trail records it
2. Remove the setting. While it is set, that Admin gets the role back at any start when nobody holds it, also after
   another Admin has reset their sign-in. The log warns at each start until it is gone
