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

namespace Tests\Integration\FreeDSx\Ldap\Configuration;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;

/**
 * The manager passes every access rule, leaving only the server-owned link guard to keep user content from linking
 * into cn=config.
 */
final class ServerOwnedLinkServerTest extends ServerTestCase
{
    private const PROBE_DN = 'cn=link-probe,dc=foo,dc=bar';

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        if (!extension_loaded('pcntl')) {
            return;
        }

        static::initSharedServer(
            'ldap-backend-storage',
            'tcp',
            ['--manager'],
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-backend-storage');

        parent::setUp();
    }

    public function tearDown(): void
    {
        if (!$this->status()->isSkipped()) {
            $this->deleteProbe();
        }

        parent::tearDown();
    }

    /**
     * @param list<Control> $controls
     */
    #[DataProvider('serverOwnedLinkProvider')]
    public function test_a_write_linking_user_content_into_the_configuration_tree_is_refused(
        RequestInterface $request,
        array $controls = [],
    ): void {
        try {
            $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(
                $request,
                ...$controls,
            ));
            self::fail('A link into the configuration tree should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                [
                    ResultCode::UNWILLING_TO_PERFORM,
                    'The attribute "seeAlso" cannot name an entry in a server-owned naming context.',
                ],
                [
                    $e->getCode(),
                    $e->getMessage(),
                ],
            );
        }
    }

    /**
     * @return iterable<string, array{0: RequestInterface, 1?: list<Control>}>
     */
    public static function serverOwnedLinkProvider(): iterable
    {
        yield 'an add naming the manager' => [self::personSeeing(ConfigDn::Manager->value)];
        yield 'an add naming a configuration entry that does not exist' => [
            self::personSeeing('cn=nothing,cn=config'),
        ];
        yield 'a modify adding a link to the manager' => [self::modifyingRoot(Change::add(
            'seeAlso',
            ConfigDn::Manager->value,
        ))];
        yield 'a modify replacing the links with one to the manager' => [self::modifyingRoot(Change::replace(
            'seeAlso',
            ConfigDn::Manager->value,
        ))];
        yield 'a modify replacing the links with one to a configuration entry that does not exist' => [
            self::modifyingRoot(Change::replace(
                'seeAlso',
                'cn=nothing,cn=config',
            )),
        ];
        yield 'a modify removing every link then adding one to the manager' => [self::modifyingRoot(
            Change::add(
                'seeAlso',
                'dc=foo,dc=bar',
            ),
            Change::reset('seeAlso'),
            Change::add(
                'seeAlso',
                ConfigDn::Manager->value,
            ),
        )];
        yield 'a modify changing the object classes and adding a link to the manager' => [self::modifyingRoot(
            Change::add(
                'objectClass',
                'extensibleObject',
            ),
            Change::add(
                'seeAlso',
                ConfigDn::Manager->value,
            ),
        )];
        yield 'a modify asking for the entry it leaves while adding a link to the manager' => [
            self::modifyingRoot(Change::add(
                'seeAlso',
                ConfigDn::Manager->value,
            )),
            [Controls::postRead('seeAlso')],
        ];
    }

    private function deleteProbe(): void
    {
        try {
            $this->asManager(static fn(LdapClient $manager) => $manager->sendAndReceive(Operations::delete(
                self::PROBE_DN,
            )));
        } catch (OperationException) {
        }
    }

    private static function personSeeing(string $dn): RequestInterface
    {
        return Operations::add(Entry::fromArray(
            self::PROBE_DN,
            [
                'objectClass' => ['person'],
                'cn' => ['link-probe'],
                'sn' => ['Probe'],
                'seeAlso' => [$dn],
            ],
        ));
    }

    private static function modifyingRoot(Change ...$changes): RequestInterface
    {
        return Operations::modify(
            'dc=foo,dc=bar',
            ...$changes,
        );
    }
}
