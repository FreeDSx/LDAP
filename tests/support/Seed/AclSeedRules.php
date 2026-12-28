<?php

declare(strict_types=1);

namespace Tests\Support\FreeDSx\Ldap\Seed;

use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessTarget;
use Tests\Support\FreeDSx\Ldap\LdapAclCommand;

/**
 * The access rules the ACL seed's tests are held to.
 */
final class AclSeedRules
{
    private const PEOPLE_DN = 'ou=people,dc=foo,dc=bar';

    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    /**
     * The denies for anyone reach the administrators too.
     */
    private const AHEAD_OF_DENIES = 0;

    private const DENIES = 10;

    private const ALLOWS = 20;

    /**
     * @return list<AccessRule>
     */
    public static function rules(): array
    {
        return [
            ...self::administrators(),
            ...self::operationDenies(),
            ...self::spelledMemberDenies(),
            ...self::configuredSpellingRules(),
            ...self::attributeDenies(),
            ...self::writes(),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function administrators(): array
    {
        return [
            AccessRule::allow(
                'administrators see and rename everything',
                self::AHEAD_OF_DENIES,
                [
                    AccessRight::Search,
                    AccessRight::Rename,
                ],
            )
                ->to(AccessSubject::administrators())
                ->on(AccessTarget::everyEntry()),
            AccessRule::allow(
                'administrators read passwords',
                self::AHEAD_OF_DENIES,
                [AccessRight::Read],
            )
                ->to(AccessSubject::administrators())
                ->on(AccessTarget::everyEntry())
                ->forAttributes('userPassword'),
            AccessRule::allow(
                'administrators see confidential passwords',
                self::AHEAD_OF_DENIES,
                [AccessRight::ReadConfidential],
            )
                ->to(AccessSubject::administrators())
                ->forAttributes('userPassword'),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function operationDenies(): array
    {
        return [
            AccessRule::deny(
                'entries only administrators see',
                self::DENIES,
                [AccessRight::Search],
            )
                ->to(AccessSubject::anyone())
                ->on(
                    AccessTarget::entry(LdapAclCommand::HIDDEN_DN),
                    AccessTarget::entry(LdapAclCommand::VAULTED_DN),
                    AccessTarget::entry(LdapAclCommand::UNSTORED_VAULTED_DN),
                ),
            // Only bites if the member value spelled by OID is recognized as cn=user.
            AccessRule::deny(
                'no comparing for a member spelled by OID',
                self::DENIES,
                [AccessRight::Compare],
            )
                ->to(AccessSubject::group(LdapAclCommand::OID_MEMBER_GROUP_DN))
                ->on(AccessTarget::entry(LdapAclCommand::SPELLED_TARGET_DN)),
            // Only bites if both configured DNs, spelled by an alias and an OID, are respelled.
            AccessRule::deny(
                'no comparing under another spelling',
                self::DENIES,
                [AccessRight::Compare],
            )
                ->to(AccessSubject::user('commonName=user,dc=foo,dc=bar'))
                ->on(AccessTarget::entry('2.5.4.3=configured-spelling,dc=foo,dc=bar')),
            // Only the new DN of a rename can match it.
            AccessRule::deny(
                'reserved name',
                self::DENIES,
                [AccessRight::Rename],
            )
                ->to(AccessSubject::anyone())
                ->on(AccessTarget::entry('cn=reserved,' . self::PEOPLE_DN)),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function spelledMemberDenies(): array
    {
        $target = AccessTarget::entry(LdapAclCommand::SPELLED_TARGET_DN);

        // Each only bites if its group's member value, spelled another way, is recognized.
        return [
            self::unreadable(
                'member spelled by OID',
                AccessSubject::group(LdapAclCommand::OID_MEMBER_GROUP_DN),
                $target,
                'description',
            ),
            self::unreadable(
                'member spelled by an alias',
                AccessSubject::group(LdapAclCommand::ALIAS_MEMBER_GROUP_DN),
                $target,
                'title',
            ),
            self::unreadable(
                'member added later',
                AccessSubject::group(LdapAclCommand::LATE_MEMBER_GROUP_DN),
                $target,
                'street',
            ),
            self::unreadable(
                'member of nested groups',
                AccessSubject::group(LdapAclCommand::NESTED_GROUP_DN),
                $target,
                'physicalDeliveryOfficeName',
            ),
            self::unreadable(
                'unique member',
                AccessSubject::group(
                    LdapAclCommand::UNIQUE_MEMBER_GROUP_DN,
                    'uniqueMember',
                ),
                $target,
                'postalCode',
            ),
            self::unreadable(
                'renamed unique member',
                AccessSubject::group(
                    LdapAclCommand::RENAMED_UNIQUE_MEMBER_GROUP_DN,
                    'uniqueMember',
                ),
                $target,
                'l',
            ),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function configuredSpellingRules(): array
    {
        $target = AccessTarget::entry(LdapAclCommand::CONFIGURED_SPELLING_DN);

        // Each only applies if the one configured DN it spells another way is respelled.
        return [
            self::unreadable(
                'user spelled by an alias',
                AccessSubject::user('commonName=user,dc=foo,dc=bar'),
                $target,
                'description',
            ),
            self::unreadable(
                'entry spelled by OID',
                AccessSubject::user(self::USER_DN),
                AccessTarget::entry('2.5.4.3=configured-spelling,dc=foo,dc=bar'),
                'title',
            ),
            self::unreadable(
                'subtree spelled by an alias',
                AccessSubject::user(self::USER_DN),
                AccessTarget::subtree('commonName=configured-spelling,dc=foo,dc=bar'),
                'street',
            ),
            self::unreadable(
                'subtree of users spelled by OID',
                AccessSubject::userSubtree('2.5.4.3=user,dc=foo,dc=bar'),
                $target,
                'l',
            ),
            // An allow: a group that cannot be read makes a deny apply all the same.
            self::readable(
                'group spelled by an alias',
                AccessSubject::group('commonName=blocked-oid,dc=foo,dc=bar'),
                $target,
                'postalCode',
            ),
            self::readable(
                'member attribute spelled by OID',
                AccessSubject::group(
                    LdapAclCommand::OID_MEMBER_GROUP_DN,
                    '2.5.4.31',
                ),
                $target,
                'st',
            ),
            self::unreadable(
                'readable to the groups only',
                AccessSubject::anyone(),
                $target,
                'postalCode',
                'st',
            ),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function attributeDenies(): array
    {
        $anyone = AccessSubject::anyone();

        return [
            // Only bites if the alias is recognized as sn.
            self::unreadable(
                'attribute spelled by an alias',
                $anyone,
                AccessTarget::entry(LdapAclCommand::DELEGATE_DN),
                'surname',
            ),
            // Only bites on memberOf if a back-link is judged apart from the entry.
            self::unreadable(
                'nickname and groups',
                $anyone,
                AccessTarget::entry(LdapAclCommand::NICKNAMED_DN),
                'givenName',
                'memberOf',
            ),
            self::unreadable(
                'private members',
                $anyone,
                AccessTarget::entry(LdapAclCommand::PRIVATE_MEMBERS_GROUP_DN),
                'member',
            ),
            // Only bites if attribute names match in any case.
            self::unreadable(
                'phone numbers',
                $anyone,
                AccessTarget::everyEntry(),
                'TelephoneNumber',
            ),
            self::unreadable(
                'withheld from the user',
                AccessSubject::user(self::USER_DN),
                AccessTarget::everyEntry(),
                'employeeNumber',
                'initials',
            ),
            AccessRule::deny(
                'fixed titles',
                self::DENIES,
                [
                    AccessRight::Add,
                    AccessRight::Modify,
                ],
            )
                ->to($anyone)
                ->on(AccessTarget::subtree(self::PEOPLE_DN))
                ->forAttributes('title'),
        ];
    }

    /**
     * @return list<AccessRule>
     */
    private static function writes(): array
    {
        return [
            AccessRule::allow(
                'renaming people',
                self::ALLOWS,
                [AccessRight::Rename],
            )
                ->to(AccessSubject::authenticated())
                ->on(AccessTarget::subtree(self::PEOPLE_DN)),
            // A rename writes the RDN attribute.
            self::writable(
                'names of people',
                AccessSubject::authenticated(),
                AccessTarget::subtree(self::PEOPLE_DN),
                'cn',
            ),
            self::writable(
                'own entry',
                AccessSubject::self(),
                AccessTarget::everyEntry(),
                '*',
            ),
            self::writable(
                'delegated people',
                AccessSubject::user(LdapAclCommand::DELEGATE_DN),
                AccessTarget::subtree(self::PEOPLE_DN),
                '*',
            ),
            self::writable(
                'staff notes',
                AccessSubject::group(LdapAclCommand::NOTE_WRITERS_GROUP_DN),
                AccessTarget::entry(LdapAclCommand::STAFF_NOTES_DN),
                'description',
            ),
        ];
    }

    private static function unreadable(
        string $name,
        AccessSubject $subject,
        AccessTarget $target,
        string ...$attributes,
    ): AccessRule {
        return AccessRule::deny(
            $name,
            self::DENIES,
            [AccessRight::Read],
        )
            ->to($subject)
            ->on($target)
            ->forAttributes(...$attributes);
    }

    private static function readable(
        string $name,
        AccessSubject $subject,
        AccessTarget $target,
        string ...$attributes,
    ): AccessRule {
        return AccessRule::allow(
            $name,
            self::AHEAD_OF_DENIES,
            [AccessRight::Read],
        )
            ->to($subject)
            ->on($target)
            ->forAttributes(...$attributes);
    }

    private static function writable(
        string $name,
        AccessSubject $subject,
        AccessTarget $target,
        string ...$attributes,
    ): AccessRule {
        return AccessRule::allow(
            $name,
            self::ALLOWS,
            [AccessRight::Modify],
        )
            ->to($subject)
            ->on($target)
            ->forAttributes(...$attributes);
    }
}
