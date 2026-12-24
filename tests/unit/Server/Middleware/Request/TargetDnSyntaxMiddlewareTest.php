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

namespace Tests\Unit\FreeDSx\Ldap\Server\Middleware\Request;

use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Entry\Rdn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\ModifyDnRequest;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Middleware\Request\TargetDnSyntaxMiddleware;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Middleware\RecordingMiddlewareHandler;

final class TargetDnSyntaxMiddlewareTest extends TestCase
{
    private TargetDnSyntaxMiddleware $subject;

    private RecordingMiddlewareHandler $next;

    protected function setUp(): void
    {
        $this->subject = new TargetDnSyntaxMiddleware();
        $this->next = new RecordingMiddlewareHandler(new CallLog());
    }

    #[DataProvider('malformedDnProvider')]
    public function test_a_request_naming_a_malformed_dn_is_refused_with_invalid_dn_syntax(RequestInterface $request): void
    {
        try {
            $this->subject->process(
                $this->contextFor($request),
                $this->next,
            );
            self::fail('A request naming a malformed DN should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }

        self::assertNull($this->next->received);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function malformedDnProvider(): iterable
    {
        yield 'a modify target' => [
            Operations::modify(
                'nonsense,dc=foo,dc=bar',
                Change::replace(
                    'description',
                    'x',
                ),
            ),
        ];
        yield 'a delete target' => [Operations::delete('cn=a,,dc=foo,dc=bar')];
        yield 'a compare target' => [
            Operations::compare(
                '=x,dc=foo,dc=bar',
                'cn',
                'x',
            ),
        ];
        yield 'a rename target' => [
            new ModifyDnRequest(
                '=x,dc=foo,dc=bar',
                'cn=b',
                true,
            ),
        ];
        yield 'a new superior' => [
            Operations::move(
                'cn=a,dc=foo,dc=bar',
                'nonsense,dc=foo,dc=bar',
            ),
        ];
        yield 'a search base' => [Operations::search(Filters::present('objectClass'))->base('nonsense')];
        yield 'a new rdn with an unescaped comma' => [
            Operations::rename(
                'cn=a,dc=foo,dc=bar',
                'cn=x,ou=y',
            ),
        ];
        yield 'a new rdn with an unescaped comma and invalid hexpair' => [
            Operations::rename(
                'cn=a,dc=foo,dc=bar',
                'cn=x,bad\FF',
            ),
        ];
        yield 'a new rdn with an unescaped comma and expanding escapes' => [
            Operations::rename(
                'cn=a,dc=foo,dc=bar',
                'cn=x,' . str_repeat(
                    '\"',
                    3000,
                ) . ',bad',
            ),
        ];
        yield 'a new rdn ending in a dangling backslash' => [
            new ModifyDnRequest(
                'cn=a,ou=users,dc=foo,dc=bar',
                new Rdn(
                    'cn',
                    'bob\\',
                ),
                true,
            ),
        ];
    }

    #[DataProvider('nonUtf8DnProvider')]
    public function test_a_request_naming_a_dn_that_is_not_utf8_is_refused_with_invalid_dn_syntax(
        RequestInterface $request,
    ): void {
        try {
            $this->subject->process(
                $this->contextFor($request),
                $this->next,
            );
            self::fail('A request naming a DN that is not UTF-8 should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::INVALID_DN_SYNTAX,
                $e->getCode(),
            );
        }

        self::assertNull($this->next->received);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function nonUtf8DnProvider(): iterable
    {
        $values = [
            'raw octets' => "\xFF\xFE",
            'a hexpair' => '\FF',
            'a hexpair before a raw octet' => '\C3' . "\xA9",
            'a raw octet before a hexpair' => "\xC3" . '\A9',
        ];

        foreach ($values as $kind => $value) {
            yield "an add target, $kind" => [
                Operations::add(Entry::fromArray(
                    "cn=$value,dc=foo,dc=bar",
                    ['cn' => 'x'],
                )),
            ];
            yield "a modify target, $kind" => [
                Operations::modify(
                    "cn=$value,dc=foo,dc=bar",
                    Change::replace(
                        'description',
                        'x',
                    ),
                ),
            ];
            yield "a delete target, $kind" => [Operations::delete("cn=$value,dc=foo,dc=bar")];
            yield "a compare target, $kind" => [
                Operations::compare(
                    "cn=$value,dc=foo,dc=bar",
                    'cn',
                    'x',
                ),
            ];
            yield "a rename target, $kind" => [
                Operations::rename(
                    "cn=$value,dc=foo,dc=bar",
                    'cn=b',
                ),
            ];
            yield "a new superior, $kind" => [
                Operations::move(
                    'cn=a,dc=foo,dc=bar',
                    "ou=$value,dc=foo,dc=bar",
                ),
            ];
            yield "a new rdn, $kind" => [
                Operations::rename(
                    'cn=a,dc=foo,dc=bar',
                    "cn=$value",
                ),
            ];
            yield "a search base, $kind" => [
                Operations::search(Filters::present('objectClass'))->base("cn=$value,dc=foo,dc=bar"),
            ];
        }
    }

    #[DataProvider('wellFormedDnProvider')]
    public function test_a_request_naming_only_well_formed_dns_passes_through(RequestInterface $request): void
    {
        $this->subject->process(
            $this->contextFor($request),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function wellFormedDnProvider(): iterable
    {
        yield 'a modify target' => [
            Operations::modify(
                'cn=a,dc=foo,dc=bar',
                Change::replace(
                    'description',
                    'x',
                ),
            ),
        ];
        yield 'a rename under the root' => [
            Operations::move(
                'cn=a,dc=foo,dc=bar',
                '',
            ),
        ];
        yield 'a non-ASCII target' => [Operations::delete('cn=josé,dc=foo,dc=bar')];
        yield 'a non-ASCII target named by hexpairs' => [Operations::delete('cn=jos\C3\A9,dc=foo,dc=bar')];
        yield 'a rename to a non-ASCII new rdn' => [
            Operations::rename(
                'cn=a,dc=foo,dc=bar',
                'cn=josé',
            ),
        ];
        yield 'a search of the root DSE' => [Operations::search(Filters::present('objectClass'))->base('')];
        yield 'a request naming no DN' => [Operations::whoami()];
        yield 'a search base at the exact length limit' => [
            Operations::search(Filters::present('objectClass'))->base(
                'cn=' . str_repeat(
                    'a',
                    Dn::MAX_LENGTH - 17,
                ) . ',dc=foo,dc=bar',
            ),
        ];
    }

    #[DataProvider('oversizedDnProvider')]
    public function test_a_request_naming_an_oversized_dn_is_refused_with_admin_limit_exceeded(
        RequestInterface $request,
    ): void {
        try {
            $this->subject->process(
                $this->contextFor($request),
                $this->next,
            );
            self::fail('A request naming an oversized DN should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        self::assertNull($this->next->received);
    }

    /**
     * @return iterable<string, array{RequestInterface}>
     */
    public static function oversizedDnProvider(): iterable
    {
        $over = 'cn=' . str_repeat(
            'a',
            Dn::MAX_LENGTH - 16,
        ) . ',dc=foo,dc=bar';
        $half = 'cn=' . str_repeat(
            'a',
            5000,
        );
        $expandingQuotes = 'cn=' . str_repeat(
            '\"',
            3000,
        ) . ',dc=foo,dc=bar';
        $expandingUnicode = 'cn=' . str_repeat(
            "\u{FDFA}",
            2000,
        ) . ',dc=foo,dc=bar';

        yield 'a search base past the byte limit' => [
            Operations::search(Filters::present('objectClass'))->base($over),
        ];
        yield 'a compare target past the byte limit' => [
            Operations::compare(
                $over,
                'cn',
                'a',
            ),
        ];
        yield 'an add target past the byte limit' => [
            Operations::add(Entry::fromArray(
                $over,
                ['cn' => 'x'],
            )),
        ];
        yield 'a modify target past the byte limit' => [
            Operations::modify(
                $over,
                Change::replace(
                    'description',
                    'x',
                ),
            ),
        ];
        yield 'a delete target past the byte limit' => [Operations::delete($over)];
        yield 'a rename target past the byte limit' => [
            Operations::rename(
                $over,
                'cn=b',
            ),
        ];
        yield 'a new superior past the byte limit' => [
            Operations::move(
                'cn=a,dc=foo,dc=bar',
                $over,
            ),
        ];
        yield 'a new rdn past the byte limit' => [
            Operations::rename(
                'cn=a,dc=foo,dc=bar',
                'cn=' . str_repeat(
                    'a',
                    Dn::MAX_LENGTH,
                ),
            ),
        ];
        yield 'a rename whose resulting dn passes the byte limit' => [
            new ModifyDnRequest(
                'cn=a,dc=foo,dc=bar',
                $half,
                true,
                $half . ',dc=foo,dc=bar',
            ),
        ];
        yield 'a malformed dn past the byte limit rejected before parsing' => [
            Operations::delete(str_repeat(
                'x',
                Dn::MAX_LENGTH + 1,
            )),
        ];
        yield 'a dn expanding past the limit through escape normalization' => [
            Operations::delete($expandingQuotes),
        ];
        yield 'a dn expanding past the limit through NFKC normalization' => [
            Operations::delete($expandingUnicode),
        ];
        yield 'a new rdn expanding the resulting dn past the limit through NFKC' => [
            Operations::rename(
                'cn=a,dc=foo,dc=bar',
                'cn=' . str_repeat(
                    "\u{FDFA}",
                    2000,
                ),
            ),
        ];
    }

    private function contextFor(RequestInterface $request): ServerRequestContext
    {
        return new ServerRequestContext(new LdapMessageRequest(
            1,
            $request,
        ));
    }
}
