<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Seed;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Operation\OperationType;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Rule\AttributeRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\ControlRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\OperationRule;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationAccess;
use FreeDSx\Ldap\Server\AccessControl\Rule\RelocationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\AccessControl\Target\Target;

/**
 * The backend storage seed's naming context and the standing grants its rename and delete tests rely on.
 */
final class BackendSeedGrants
{
    public const NAMING_CONTEXT = 'dc=foo,dc=bar';

    /**
     * Holds ModifyDn without administrator rights, which holds its renames to the per-entry rules.
     */
    public const MOVER_DN = 'cn=mover,dc=foo,dc=bar';

    public const MOVER_PASSWORD = '12345';

    /**
     * Holds cn=mover and is named only by the relocation grant.
     */
    public const MOVERS_GROUP_DN = 'cn=movers,dc=foo,dc=bar';

    /**
     * Entries may be renamed inside this container but never moved out of it.
     */
    public const PINNED_CONTAINER_DN = 'ou=pinned,dc=foo,dc=bar';

    /**
     * Nothing may be moved into this container.
     */
    public const SEALED_CONTAINER_DN = 'ou=sealed,dc=foo,dc=bar';

    /**
     * Holds Delete without administrator rights, plus the subtree delete control beneath one container.
     */
    public const PRUNER_DN = 'cn=pruner,dc=foo,dc=bar';

    public const PRUNER_PASSWORD = '12345';

    /**
     * The only container cn=pruner may delete as a subtree.
     */
    public const PRUNABLE_CONTAINER_DN = 'ou=prunable,dc=foo,dc=bar';

    /**
     * An entry cn=pruner may not delete on its own.
     */
    public const PRUNE_GUARDED_DN = 'cn=guarded,ou=prunable,dc=foo,dc=bar';

    /**
     * Holds Add without administrator rights.
     */
    public const ADDER_DN = 'cn=adder,dc=foo,dc=bar';

    public static function grant(AclRules $rules): AclRules
    {
        return self::grantAdds(self::grantSubtreeDeletes(self::grantSubtreeMoves($rules)));
    }

    private static function grantAdds(AclRules $rules): AclRules
    {
        $adder = Subject::dn(self::ADDER_DN);

        return $rules
            ->append(OperationRule::allow(
                $adder,
                Target::subtree(self::NAMING_CONTEXT),
                OperationType::Add,
            ))
            ->append(AttributeRule::allow(
                $adder,
                Target::subtree(self::NAMING_CONTEXT),
                'objectClass',
                'cn',
                'sn',
            )->forWrite());
    }

    /**
     * Lets cn=mover rename entries without administrator rights, while pinning one container shut.
     */
    private static function grantSubtreeMoves(AclRules $rules): AclRules
    {
        $mover = Subject::dn(self::MOVER_DN);

        return $rules
            ->append(
                OperationRule::allow(
                    $mover,
                    Target::subtree(self::NAMING_CONTEXT),
                    OperationType::ModifyDn,
                ),
            )
            ->append(
                AttributeRule::allow(
                    $mover,
                    Target::subtree(self::NAMING_CONTEXT),
                    'cn',
                    'ou',
                )->forWrite(),
            )
            // Denies first, since the first match wins.
            ->append(
                RelocationRule::deny(
                    $mover,
                    Target::subtree(self::PINNED_CONTAINER_DN),
                    RelocationAccess::Out,
                ),
                RelocationRule::deny(
                    $mover,
                    Target::subtree(self::SEALED_CONTAINER_DN),
                    RelocationAccess::In,
                ),
                RelocationRule::allow(
                    Subject::group(self::MOVERS_GROUP_DN),
                    Target::subtree(self::NAMING_CONTEXT),
                ),
            );
    }

    /**
     * Lets cn=pruner delete anywhere, but delete a subtree only beneath the prunable container.
     */
    private static function grantSubtreeDeletes(AclRules $rules): AclRules
    {
        $pruner = Subject::dn(self::PRUNER_DN);

        return $rules
            // Denies first, since the first match wins.
            ->append(
                OperationRule::deny(
                    $pruner,
                    Target::dn(self::PRUNE_GUARDED_DN),
                    OperationType::Delete,
                ),
                OperationRule::allow(
                    $pruner,
                    Target::subtree(self::NAMING_CONTEXT),
                    OperationType::Delete,
                ),
            )
            ->append(
                ControlRule::allow(
                    $pruner,
                    Target::subtree(self::PRUNABLE_CONTAINER_DN),
                    Control::OID_SUBTREE_DELETE,
                ),
            );
    }
}
