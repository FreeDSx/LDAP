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

namespace Tests\Integration\FreeDSx\Ldap;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ReadEntry\PostReadResponseControl;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Exception\ConnectionException;
use FreeDSx\Ldap\Exception\UnsolicitedNotificationException;
use FreeDSx\Ldap\LdapClient;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\SimpleBindRequest;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use Tests\Integration\FreeDSx\Ldap\Runner\Concern\PcntlRunnerTrait;
use Tests\Support\FreeDSx\Ldap\RawClientQueueTrait;
use Tests\Support\FreeDSx\Ldap\TestWorker;

final class LdapProxyTest extends ServerTestCase
{
    use PcntlRunnerTrait;
    use RawClientQueueTrait;

    public static function setUpBeforeClass(): void
    {
        parent::setUpBeforeClass();

        static::initSharedServer(
            'ldap-proxy',
            'tcp',
        );
    }

    public static function tearDownAfterClass(): void
    {
        parent::tearDownAfterClass();
        static::tearDownSharedServer();
    }

    public function setUp(): void
    {
        $this->setServerMode('ldap-proxy');
        parent::setUp();
    }

    public function testItBindsToTheProxy(): void
    {
        $this->authenticateUser();

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testItRetrievesTheRootDse(): void
    {
        $this->authenticateUser();

        self::assertNotEmpty($this->ldapClient()->readOrFail()->toArray());
    }

    public function testItForwardsWritesToUpstream(): void
    {
        $client = $this->ldapClient();
        $dn = 'cn=written,dc=foo,dc=bar';

        $this->asAdmin(fn(LdapClient $admin) => $admin->create(Entry::fromArray(
            $dn,
            [
                'cn' => ['written'],
                'sn' => ['Written'],
                'objectClass' => ['inetOrgPerson'],
            ],
        )));
        self::assertTrue(
            $client->compare($dn, 'sn', 'Written'),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->send(Operations::modify(
            $dn,
            Change::replace('sn', 'Changed'),
        )));
        self::assertTrue(
            $client->compare($dn, 'sn', 'Changed'),
        );

        $this->asAdmin(fn(LdapClient $admin) => $admin->delete($dn));
        self::assertNull($client->read($dn));
    }

    public function testItPagesThroughForwardedResults(): void
    {
        $this->authenticateUser();

        $paging = $this->ldapClient()->paging(
            Operations::search(
                Filters::equal(
                    'objectClass',
                    'inetOrgPerson',
                ),
            )->base('dc=foo,dc=bar'),
            5,
        );

        $entries = $paging->getEntries();
        while ($paging->hasEntries()) {
            $entries->add(...$paging->getEntries()->toArray());
        }

        // Upstream seeds 12 generated entries plus cn=user and cn=admin.
        self::assertCount(
            14,
            $entries,
        );
    }

    public function testItForwardsAVlvSearch(): void
    {
        $this->authenticateUser();

        $vlv = $this->ldapClient()->vlv(
            Operations::search(Filters::equal(
                'objectClass',
                'inetOrgPerson',
            ))->base('dc=foo,dc=bar'),
            'cn',
            2,
        );
        $entries = $vlv->startAt(3)->getEntries();

        // Upstream seeds 12 generated entries plus cn=user and cn=admin.
        self::assertSame(
            [3, 3, 14],
            [
                count($entries),
                $vlv->listOffset(),
                $vlv->listSize(),
            ],
        );
    }

    public function testItForwardsAResponseControlFromUpstream(): void
    {
        $this->authenticateAdmin();

        $response = $this->ldapClient()->send(
            Operations::add(Entry::fromArray(
                'ou=proxied-ctrl,dc=foo,dc=bar',
                [
                    'ou' => ['proxied-ctrl'],
                    'objectClass' => ['organizationalUnit'],
                ],
            )),
            Controls::postRead('ou'),
        );

        $postRead = $response?->controls()->get(Control::OID_POST_READ);
        self::assertInstanceOf(
            PostReadResponseControl::class,
            $postRead,
        );
        self::assertSame(
            ['proxied-ctrl'],
            $postRead->getEntry()->get('ou')?->getValues(),
        );
    }

    public function testItRelaysThePagingControlOnASizeLimitedPage(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                ),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                Operations::search(Filters::equal(
                    'objectClass',
                    'inetOrgPerson',
                ))
                    ->base('dc=foo,dc=bar')
                    ->sizeLimit(3),
                Controls::paging(5),
            ));

            do {
                $message = $queue->getMessage(2);
            } while (!$message->getResponse() instanceof SearchResultDone);
        } finally {
            $queue->close();
        }

        self::assertSame(
            ResultCode::SIZE_LIMIT_EXCEEDED,
            $message->getResponse()->getResultCode(),
        );
        self::assertTrue($message->controls()->has(Control::OID_PAGING));
    }

    public function testARequestPastTheAnonymousSizeLimitEndsAProxiedSessionWithoutABind(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                self::searchPastTheAnonymousSize(),
            ));
            $queue->getMessage();
            self::fail('The connection ended without a notice of disconnection.');
        } catch (UnsolicitedNotificationException $e) {
            self::assertTrue($e->isNoticeOfDisconnection());
            self::assertSame(
                ResultCode::PROTOCOL_ERROR,
                $e->getCode(),
            );
        } finally {
            $queue->close();
        }
    }

    public function testARequestPastTheAnonymousSizeLimitIsForwardedOnceTheProxiedSessionBinds(): void
    {
        $queue = $this->rawQueue();

        try {
            $queue->sendMessage(new LdapMessageRequest(
                1,
                new SimpleBindRequest(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                ),
            ));
            $queue->getMessage(1);

            $queue->sendMessage(new LdapMessageRequest(
                2,
                self::searchPastTheAnonymousSize(),
            ));
            self::assertSame(
                [2 => ResultCode::SUCCESS],
                $this->resultCodesFor(
                    $queue,
                    2,
                ),
            );
        } finally {
            $queue->close();
        }
    }

    public function testItUpgradesTheDownstreamConnectionWithStartTls(): void
    {
        $this->ldapClient()->startTls();
        $this->authenticateUser();

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testARefusedBindLeavesTheUpstreamSessionAnonymous(): void
    {
        $this->authenticateUser();
        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );

        try {
            $this->ldapClient()->send(Operations::bindAnonymously());
            self::fail('The proxy was expected to refuse an anonymous bind.');
        } catch (BindException) {
        }

        self::assertSame(
            '',
            $this->ldapClient()->whoami(),
        );
    }

    public function testARefusedBindLeavesTheUpstreamSessionAnonymousWhenAuthenticationIsNotRequired(): void
    {
        $this->createServerProcess(
            'tcp',
            ['--no-require-authentication'],
        );
        $this->authenticateUser();
        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );

        try {
            $this->ldapClient()->send(Operations::bindAnonymously());
            self::fail('The proxy was expected to refuse an anonymous bind.');
        } catch (BindException) {
        }

        self::assertSame(
            '',
            $this->ldapClient()->whoami(),
        );
    }

    public function testABindPastTheElementLimitLeavesTheUpstreamSessionAnonymous(): void
    {
        $this->authenticateUser();
        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );

        try {
            $this->ldapClient()->sendAndReceive(
                Operations::bind(
                    'cn=user,dc=foo,dc=bar',
                    '12345',
                ),
                ...array_fill(
                    0,
                    60_000,
                    new Control('1.2.3.4'),
                ),
            );
            self::fail('The proxy accepted a bind past the element limit.');
        } catch (BindException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        self::assertSame(
            '',
            $this->ldapClient()->whoami(),
        );
    }

    public function testLosingTheUpstreamEndsTheProxiedSession(): void
    {
        $this->authenticateUser();
        self::assertNotEmpty($this->ldapClient()->search(
            Operations::search(Filters::equal('objectClass', 'inetOrgPerson'))
                ->base('dc=foo,dc=bar'),
        )->toArray());

        self::killUpstreamConnections();

        try {
            $this->ldapClient()->whoami();
            self::fail('The proxy was expected to end the session with its upstream.');
        } catch (ConnectionException $e) {
            self::assertSame(
                ResultCode::UNAVAILABLE,
                $e->getCode(),
            );
        }
    }

    public function testTheClientCanRebuildASessionTheUpstreamEnded(): void
    {
        $this->authenticateUser();
        self::killUpstreamConnections();

        try {
            $this->ldapClient()->whoami();
        } catch (ConnectionException) {
        }

        $this->authenticateUser();

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    public function testItProtectsTheUpstreamHopBeforeForwardingAnythingUnbound(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--upstream-start-tls',
                '--upstream-require-confidentiality=all',
            ],
        );

        // The upstream refuses every unprotected operation, so an answer at all proves the hop was upgraded first.
        self::assertSame(
            '',
            $this->ldapClient()->whoami(),
        );
    }

    public function testItProtectsTheUpstreamHopForABindThatFollowsNoOtherOperation(): void
    {
        $this->createServerProcess(
            'tcp',
            [
                '--upstream-start-tls',
                '--upstream-require-confidentiality=all',
            ],
        );

        $this->authenticateUser();

        self::assertSame(
            'dn:cn=user,dc=foo,dc=bar',
            $this->ldapClient()->whoami(),
        );
    }

    /**
     * Ends the forked upstream sessions while leaving its listener accepting, so only the proxied hop is lost.
     */
    private static function killUpstreamConnections(): void
    {
        $pattern = sprintf(
            'ldap-server.php.*--port=%d',
            TestWorker::port(TestWorker::OFFSET_UPSTREAM),
        );
        exec(
            sprintf('pgrep -f %s', escapeshellarg($pattern)),
            $pids,
        );
        sort($pids);

        // The listener is the oldest of them, and every process forked from it is holding a proxied connection.
        foreach (array_slice($pids, 1) as $pid) {
            posix_kill((int) $pid, SIGKILL);
        }

        usleep(300_000);
    }

    /**
     * A base search a little over the 256 KiB a session without a bind may send, matching nothing.
     */
    private static function searchPastTheAnonymousSize(): SearchRequest
    {
        return Operations::search(Filters::equal(
            'jpegPhoto',
            str_repeat(
                'x',
                300_000,
            ),
        ))
            ->base('dc=foo,dc=bar')
            ->useBaseScope();
    }
}
