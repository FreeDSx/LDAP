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
use FreeDSx\Ldap\Schema\LdifSchemaSource;
use FreeDSx\Ldap\Server\AccessControl\AclRules;
use FreeDSx\Ldap\Server\AccessControl\Policy\AccessControlReloader;
use FreeDSx\Ldap\Server\AccessControl\Policy\ReloadableAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Policy\RuleBasedAccessControl;
use FreeDSx\Ldap\Server\AccessControl\Rule\ExtendedOperationRule;
use FreeDSx\Ldap\Server\AccessControl\Subject\Subject;
use FreeDSx\Ldap\Server\Config\Storage\PdoConfig;
use FreeDSx\Ldap\Server\Token\BindToken;
use FreeDSx\Ldap\ServerOptions;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class AccessControlReloaderTest extends TestCase
{
    private const OID = '1.2.3.4';

    private const RELOADED_SCHEMA = __DIR__ . '/../../../../resources/schema/reloaded-alias.ldif';

    private ServerOptions $options;

    private ReloadableAccessControl $accessControl;

    private AccessControlReloader $subject;

    protected function setUp(): void
    {
        $this->options = TestServerOptions::forStorage(PdoConfig::forSqlite('/var/lib/ldap.sqlite'));
        $this->accessControl = new ReloadableAccessControl(new RuleBasedAccessControl(AclRules::fromEmpty()));

        $this->subject = new AccessControlReloader($this->accessControl);
    }

    public function test_a_reloaded_access_policy_replaces_the_one_open_connections_decide_with(): void
    {
        $allowedBefore = $this->allowsTheOperation();

        $this->subject->apply((clone $this->options)->setAclRules(AclRules::fromEmpty(
            extendedOps: [ExtendedOperationRule::allow(
                Subject::anyone(),
                self::OID,
            )],
        )));

        self::assertSame(
            [false, true],
            [$allowedBefore, $this->allowsTheOperation()],
        );
    }

    public function test_a_reloaded_rule_naming_its_subject_by_an_alias_applies(): void
    {
        $this->subject->apply((clone $this->options)->setAclRules(AclRules::fromEmpty(
            extendedOps: [ExtendedOperationRule::allow(
                Subject::dn('commonName=user,dc=foo,dc=bar'),
                self::OID,
            )],
        )));

        self::assertTrue($this->allowsTheOperation());
    }

    public function test_a_reloaded_rule_naming_its_subject_by_an_alias_the_reloaded_schema_adds_applies(): void
    {
        $reloaded = TestServerOptions::forStorage(PdoConfig::forSqlite('/var/lib/ldap.sqlite'));
        $reloaded->getSchemaConfig()
            ->addSource(new LdifSchemaSource(self::RELOADED_SCHEMA));
        $reloaded->setAclRules(AclRules::fromEmpty(
            extendedOps: [ExtendedOperationRule::allow(
                Subject::dn('reloadedAlias=user,dc=foo,dc=bar'),
                self::OID,
            )],
        ));

        $this->subject->apply($reloaded);

        self::assertTrue($this->allowsTheOperation('reloadedName=user,dc=foo,dc=bar'));
    }

    private function allowsTheOperation(string $dn = 'cn=user,dc=foo,dc=bar'): bool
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
