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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Queue\Budget;

use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Budget\BudgetShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldRequests;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponse;
use FreeDSx\Ldap\Protocol\Queue\Budget\HeldResponses;
use FreeDSx\Ldap\Protocol\Queue\Budget\IdentityShare;
use FreeDSx\Ldap\Protocol\Queue\Budget\RequestBudget;
use FreeDSx\Ldap\Protocol\ServerAuthorization;
use FreeDSx\Ldap\Server\System\Resources\SystemResources;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\System\Clock\CallbackSleeper;
use Tests\Support\FreeDSx\Ldap\Server\Configuration\TestServerOptions;

final class HeldResponsesTest extends TestCase
{
    private const LIMIT = 100_000;

    private const SHARE = 25_000;

    private RequestBudget $budget;

    private ServerAuthorization $authorization;

    private IdentityShare $share;

    private HeldRequests $requests;

    private HeldResponses $subject;

    protected function setUp(): void
    {
        $this->budget = new RequestBudget(
            new CallbackSleeper(),
            $this->createMock(SystemResources::class),
        );
        $this->authorization = new ServerAuthorization(TestServerOptions::defaults());
        $this->share = new IdentityShare(
            $this->authorization,
            self::SHARE,
        );
        $this->requests = new HeldRequests(
            $this->budget,
            self::LIMIT,
            $this->share,
        );
        $this->subject = new HeldResponses(
            $this->budget,
            self::LIMIT,
            $this->share,
            $this->requests,
        );
    }

    public function test_a_response_is_counted_under_the_identity_the_connection_is_bound_as_when_it_starts(): void
    {
        $this->authorization->setToken(BindToken::fromDn('cn=user,dc=foo,dc=bar'));
        $entry = Entry::create('cn=user,dc=foo,dc=bar');

        $held = $this->subject->start(self::request());
        $held->hold($entry);

        self::assertSame(
            HeldResponse::estimate($entry),
            $this->budget->heldBy(new BudgetShare(
                'dn:cn=user,dc=foo,dc=bar',
                self::SHARE,
            )),
        );
    }

    public function test_a_response_counts_what_its_request_and_its_kept_bytes_hold_as_its_own(): void
    {
        $request = self::request();
        $this->requests->hold(
            $request,
            10_000,
            10,
            0,
        );
        $entry = Entry::create('cn=user,dc=foo,dc=bar');
        $kept = $this->budget->reserveAnyway(
            self::SHARE - 13_900 - HeldResponse::estimate($entry) + 1,
            $this->share->current(),
        );

        $held = $this->subject->start(
            $request,
            $kept,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::ADMIN_LIMIT_EXCEEDED);

        $held->refuse($entry);
    }

    public function test_bytes_kept_under_the_identity_bound_before_a_rebind_are_not_its_own(): void
    {
        $this->authorization->setToken(BindToken::fromDn('cn=before,dc=foo,dc=bar'));
        $entry = Entry::create('cn=user,dc=foo,dc=bar');
        $kept = $this->budget->reserveAnyway(
            self::SHARE - HeldResponse::estimate($entry) + 1,
            $this->share->current(),
        );
        $this->authorization->setToken(BindToken::fromDn('cn=after,dc=foo,dc=bar'));
        $othersOfTheIdentity = $this->budget->reserveAnyway(
            self::SHARE,
            $this->share->current(),
        );

        $held = $this->subject->start(
            self::request(),
            $kept,
        );

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::BUSY);

        $held->refuse($entry);
    }

    public function test_bytes_kept_between_requests_are_reserved_within_half_the_identitys_share(): void
    {
        self::assertNotNull($this->subject->reserveKept(intdiv(
            self::SHARE,
            2,
        )));
    }

    public function test_bytes_kept_between_requests_are_refused_past_half_the_identitys_share(): void
    {
        self::assertNull($this->subject->reserveKept(intdiv(
            self::SHARE,
            2,
        ) + 1));
    }

    public function test_bytes_kept_between_requests_are_refused_once_others_hold_half_the_limit(): void
    {
        $others = $this->budget->reserveAnyway(
            intdiv(
                self::LIMIT,
                2,
            ),
            new BudgetShare(
                'other',
                self::LIMIT,
            ),
        );

        self::assertNull($this->subject->reserveKept(1));
        unset($others);
    }

    private static function request(): LdapMessageRequest
    {
        return new LdapMessageRequest(
            7,
            Operations::delete('cn=foo,dc=foo,dc=bar'),
        );
    }
}
