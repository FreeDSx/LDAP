<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Seed;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;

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

    /**
     * @return list<AccessRule>
     */
    public static function rules(): array
    {
        return [
            self::adding(),
            ...self::moving(),
            ...self::deleting(),
        ];
    }

    private static function adding(): AccessRule
    {
        return AccessRule::allow(
            'adding people',
            100,
            [AccessRight::Add],
        )
            ->to(AccessSubject::user(self::ADDER_DN))
            ->on(AccessTarget::subtree(self::NAMING_CONTEXT))
            ->forAttributes(
                'objectClass',
                'cn',
                'sn',
            );
    }

    /**
     * @return list<AccessRule>
     */
    private static function moving(): array
    {
        $mover = AccessSubject::user(self::MOVER_DN);

        return [
            AccessRule::allow(
                'renaming',
                100,
                [AccessRight::Rename],
            )
                ->to($mover)
                ->on(AccessTarget::subtree(self::NAMING_CONTEXT)),
            // A rename writes the RDN attribute.
            AccessRule::allow(
                'names',
                100,
                [AccessRight::Modify],
            )
                ->to($mover)
                ->on(AccessTarget::subtree(self::NAMING_CONTEXT))
                ->forAttributes(
                    'cn',
                    'ou',
                ),
            AccessRule::deny(
                'pinned container',
                100,
                [AccessRight::MoveOut],
            )
                ->to($mover)
                ->on(AccessTarget::subtree(self::PINNED_CONTAINER_DN)),
            AccessRule::deny(
                'sealed container',
                100,
                [AccessRight::MoveIn],
            )
                ->to($mover)
                ->on(AccessTarget::subtree(self::SEALED_CONTAINER_DN)),
            AccessRule::allow(
                'moving',
                110,
                [
                    AccessRight::MoveIn,
                    AccessRight::MoveOut,
                ],
            )
                ->to(AccessSubject::group(self::MOVERS_GROUP_DN))
                ->on(AccessTarget::subtree(self::NAMING_CONTEXT)),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function deleting(): array
    {
        $pruner = AccessSubject::user(self::PRUNER_DN);

        return [
            AccessRule::deny(
                'guarded entry',
                100,
                [AccessRight::Delete],
            )
                ->to($pruner)
                ->on(AccessTarget::entry(self::PRUNE_GUARDED_DN)),
            AccessRule::allow(
                'deleting',
                110,
                [AccessRight::Delete],
            )
                ->to($pruner)
                ->on(AccessTarget::subtree(self::NAMING_CONTEXT)),
            AccessRule::allow(
                'deleting a subtree',
                110,
                [AccessRight::Control],
            )
                ->to($pruner)
                ->on(AccessTarget::subtree(self::PRUNABLE_CONTAINER_DN))
                ->forOids(Control::OID_SUBTREE_DELETE),
        ];
    }
}
