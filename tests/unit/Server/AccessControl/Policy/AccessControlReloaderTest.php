<?php

declare(strict_types=1);

/**
 * This file is part of the FreeDSx LDAP package.
 *
 * (c) Chad Sikorra <Chad.Sikorra@gmail.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */

namespace Tests\Unit\FreeDSx\Ldap\Server\AccessControl\Policy;

use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ExtendedRequest;
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessControlReloader;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessPolicyFactory;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\Backend\Storage\Adapter\InMemoryStorage;
use FreeDSx\Ldap\Server\Backend\Storage\Capability\CommittedReads\DirectReads;
use FreeDSx\Ldap\Server\Config\SchemaConfig;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRight;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessRule;
use FreeDSx\Ldap\Server\Config\Stored\Access\AccessSubject;
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\StoredAccessSettings;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\ServerListenerOptionsInterface;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;
use Tests\Support\FreeDSx\Ldap\Storage\EntryFixture;

final class AccessControlReloaderTest extends TestCase
{
    private const OID = ExtendedRequest::OID_PPOLICY_STATE_FORWARD;

    private const USER = 'cn=user,dc=foo,dc=bar';

    private const RELOADED_SCHEMA = __DIR__ . '/../../../../resources/schema/reloaded-alias.ldif';

    private ServerOptions $options;

    private InMemoryStorage $storage;

    private ReloadableAccessControl $accessControl;

    private AccessControlReloader $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::forStorage(PdoConfig::forSqlite('/var/lib/ldap.sqlite'));
        $this->storage = EntryFixture::inMemoryStorage();
        $this->accessControl = new ReloadableAccessControl(new RuleBasedAccessControl(AclRules::fromEmpty()));

        $this->subject = new AccessControlReloader(
            $this->accessControl,
            new AccessPolicyFactory(),
            new StoredAccessSettings(
                $this->storage,
                new DirectReads(),
                new AccessSection(),
                new StoredAccessRules($this->storage),
            ),
        );
    }

    public function test_an_installed_policy_replaces_the_one_open_connections_decide_with(): void
    {
        $allowedBefore = $this->allowsTheOperation();

        $this->subject->install(
            $this->options,
            $this->allowing(self::USER),
        );

        self::assertSame(
            [false, true],
            [$allowedBefore, $this->allowsTheOperation()],
        );
    }

    public function test_an_installed_rule_naming_its_subject_by_an_alias_applies(): void
    {
        $this->subject->install(
            $this->options,
            $this->allowing('commonName=user,dc=foo,dc=bar'),
        );

        self::assertTrue($this->allowsTheOperation());
    }

    public function test_an_installed_rule_naming_its_subject_by_an_alias_the_reloaded_schema_adds_applies(): void
    {
        $this->subject->install(
            $this->reloadedSchema(),
            $this->allowing('reloadedAlias=user,dc=foo,dc=bar'),
        );

        self::assertTrue($this->allowsTheOperation('reloadedName=user,dc=foo,dc=bar'));
    }

    public function test_the_revision_changes_only_with_the_stored_settings(): void
    {
        $revisions = [$this->subject->revision()];

        foreach ([[], [self::USER], [self::USER]] as $administrators) {
            $this->subject->install(
                $this->options,
                new AccessSettings($administrators),
            );
            $revisions[] = $this->subject->revision();
        }

        self::assertSame(
            [0, 0, 1, 1],
            $revisions,
        );
    }

    public function test_followed_options_decide_with_the_administrators_stored_now(): void
    {
        $this->store(new AccessSettings([self::USER]));
        $this->subject->follow($this->options);

        self::assertTrue($this->allowsTheOperation());
    }

    public function test_a_reread_decides_with_the_administrators_stored_now(): void
    {
        $this->subject->install(
            $this->options,
            new AccessSettings([self::USER]),
        );
        $before = $this->allowsTheOperation();
        $this->store(new AccessSettings(['cn=other,dc=foo,dc=bar']));

        $this->subject->reread();

        self::assertSame(
            [true, false, true],
            [
                $before,
                $this->allowsTheOperation(),
                $this->allowsTheOperation('cn=other,dc=foo,dc=bar'),
            ],
        );
    }

    public function test_a_reread_uses_the_schema_installed_and_not_one_the_options_were_given_since(): void
    {
        $options = $this->reloadedSchema();
        $this->subject->install(
            $options,
            new AccessSettings(),
        );
        $this->store(new AccessSettings(['reloadedAlias=user,dc=foo,dc=bar']));
        $options->setSchemaConfig(new SchemaConfig());

        $this->subject->reread();

        self::assertTrue($this->allowsTheOperation('reloadedName=user,dc=foo,dc=bar'));
    }

    public function test_a_refused_configuration_allows_nothing_until_one_is_installed(): void
    {
        $access = $this->allowing(self::USER);
        $this->subject->install(
            $this->options,
            $access,
        );
        $before = $this->allowsTheOperation();
        $this->subject->refuse($this->options);
        $refused = $this->allowsTheOperation();
        $this->subject->install(
            $this->options,
            $access,
        );

        self::assertSame(
            [true, false, true],
            [
                $before,
                $refused,
                $this->allowsTheOperation(),
            ],
        );
    }

    public function test_the_options_of_another_server_type_change_no_policy(): void
    {
        $generation = $this->accessControl->generation();

        $this->subject->follow($this->createStub(ServerListenerOptionsInterface::class));

        self::assertSame(
            $generation,
            $this->accessControl->generation(),
        );
    }

    private function allowing(string $dn): AccessSettings
    {
        $rule = AccessRule::allow(
            'extended',
            10,
            [AccessRight::Extended],
        );

        return (new AccessSettings())->withRules(
            $rule
                ->to(AccessSubject::user($dn))
                ->forOids(self::OID)
                ->toStored(),
        );
    }

    private function reloadedSchema(): ServerOptions
    {
        $options = clone $this->options;
        $options->getSchemaConfig()
            ->addSource(new LdifSchemaSource(self::RELOADED_SCHEMA));

        return $options;
    }

    private function store(AccessSettings $settings): void
    {
        $this->storage->store(EntryFixture::withUuid(
            (new AccessSection())->entryOf(new ServedSettings(access: $settings)),
        ));
    }

    private function allowsTheOperation(string $dn = self::USER): bool
    {
        try {
            $this->accessControl->authorizeExtendedOperation(
                BindToken::fromDn($dn),
                self::OID,
            );
        } catch (OperationException) {
            return false;
        }

        return true;
    }
}
