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
use FreeDSx\Ldap\Server\Config\Stored\AccessSettings;
use FreeDSx\Ldap\Server\Config\Stored\Rule\RuleSubject;
use FreeDSx\Ldap\Server\Configuration\Directory\Access\StoredAccessRules;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use FreeDSx\Ldap\Server\Configuration\Directory\Section\AccessSection;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\ServedSettings;
use FreeDSx\Ldap\Server\Configuration\Directory\Settings\SharedConfigAdoption;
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

        $this->subject = $this->serving(new AccessSettings());
    }

    public function test_an_adopted_policy_replaces_the_one_open_connections_decide_with(): void
    {
        $allowedBefore = $this->allowsTheOperation();

        $this->serving($this->allowing(self::USER))->adopt();

        self::assertSame(
            [false, true],
            [$allowedBefore, $this->allowsTheOperation()],
        );
    }

    public function test_an_adopted_rule_naming_its_subject_by_an_alias_applies(): void
    {
        $this->serving($this->allowing('commonName=user,dc=foo,dc=bar'))->adopt();

        self::assertTrue($this->allowsTheOperation());
    }

    public function test_an_adopted_rule_naming_its_subject_by_an_alias_the_reloaded_schema_adds_applies(): void
    {
        $this->serving(
            $this->allowing('reloadedAlias=user,dc=foo,dc=bar'),
            $this->reloadedSchema(),
        )->adopt();

        self::assertTrue($this->allowsTheOperation('reloadedName=user,dc=foo,dc=bar'));
    }

    public function test_the_revision_changes_only_with_the_stored_settings(): void
    {
        $revisions = [$this->subject->revision()];

        foreach ([[], [self::USER], [self::USER]] as $administrators) {
            $this->serving(new AccessSettings($administrators))->adopt();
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
        $this->serving(new AccessSettings([self::USER]))->adopt();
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

    public function test_a_reread_uses_the_schema_adopted_and_not_one_the_options_were_given_since(): void
    {
        $options = $this->reloadedSchema();
        $this->serving(
            new AccessSettings(),
            $options,
        )->adopt();
        $this->store(new AccessSettings(['reloadedAlias=user,dc=foo,dc=bar']));
        $options->setSchemaConfig(new SchemaConfig());

        $this->subject->reread();

        self::assertTrue($this->allowsTheOperation('reloadedName=user,dc=foo,dc=bar'));
    }

    public function test_a_replica_that_could_not_read_the_access_rules_allows_nothing_until_it_can(): void
    {
        $access = $this->allowing(self::USER);
        $this->serving($access)->adopt();
        $before = $this->allowsTheOperation();
        $this->serving(
            $access,
            adoption: new SharedConfigAdoption([ConfigDn::Access->dn()]),
        )->adopt();
        $refused = $this->allowsTheOperation();
        $this->serving($access)->adopt();

        self::assertSame(
            [true, false, true],
            [
                $before,
                $refused,
                $this->allowsTheOperation(),
            ],
        );
    }

    public function test_a_replica_that_could_not_adopt_another_section_adopts_the_access_policy(): void
    {
        $this->serving(
            $this->allowing(self::USER),
            adoption: new SharedConfigAdoption([ConfigDn::Limits->dn()]),
        )->adopt();

        self::assertTrue($this->allowsTheOperation());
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

    private function serving(
        AccessSettings $access,
        ?ServerOptions $options = null,
        ?SharedConfigAdoption $adoption = null,
    ): AccessControlReloader {
        return new AccessControlReloader(
            $this->accessControl,
            new AccessPolicyFactory(),
            new StoredAccessSettings(
                $this->storage,
                new DirectReads(),
                new AccessSection(),
                new StoredAccessRules($this->storage),
            ),
            $options ?? $this->options,
            new ServedSettings(
                access: $access,
                adoption: $adoption,
            ),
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
                ->to(RuleSubject::user($dn))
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
