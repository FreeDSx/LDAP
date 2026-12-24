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

use FreeDSx\Ldap\Control\Sorting\SortKey;
use FreeDSx\Ldap\Controls;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\Request\AbandonRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Operations;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Schema\Definition\AttributeType;
use FreeDSx\Ldap\Schema\Definition\SyntaxOid;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Schema\Validation\ValueSizeLimits;
use FreeDSx\Ldap\Search\Filters;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Middleware\Request\ValueSizeMiddleware;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Middleware\CallLog;
use Tests\Support\FreeDSx\Ldap\Middleware\RecordingMiddlewareHandler;

use function str_repeat;

final class ValueSizeMiddlewareTest extends TestCase
{
    private ValueSizeMiddleware $subject;

    private RecordingMiddlewareHandler $next;

    protected function setUp(): void
    {
        $schema = (new Schema())
            ->addAttributeType(new AttributeType(
                '1.30',
                ['gadgetPlain'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
            ))
            ->addAttributeType(new AttributeType(
                '1.31',
                ['gadgetLooser'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                extensions: [AttributeType::EXTENSION_MAX_VALUE_BYTES => ['20']],
            ))
            ->addAttributeType(new AttributeType(
                '1.32',
                ['gadgetUnbounded'],
                syntaxOid: SyntaxOid::OID_DIRECTORY_STRING,
                extensions: [AttributeType::EXTENSION_MAX_VALUE_BYTES => ['0']],
            ));

        $this->subject = new ValueSizeMiddleware(new ValueSizeLimits(
            $schema,
            10,
        ));
        $this->next = new RecordingMiddlewareHandler(new CallLog());
    }

    #[DataProvider('oversizedAssertionProvider')]
    #[DataProvider('oversizedWriteProvider')]
    public function test_a_request_carrying_a_value_past_its_types_limit_is_refused_as_an_administrative_limit(
        LdapMessageRequest $request,
    ): void {
        try {
            $this->subject->process(
                new ServerRequestContext($request),
                $this->next,
            );
            self::fail('A value past its type\'s limit should have been refused.');
        } catch (OperationException $e) {
            self::assertSame(
                ResultCode::ADMIN_LIMIT_EXCEEDED,
                $e->getCode(),
            );
        }

        self::assertNull($this->next->received);
    }

    /**
     * @return iterable<string, array{LdapMessageRequest}>
     */
    public static function oversizedWriteProvider(): iterable
    {
        yield 'an added entry value' => [
            new LdapMessageRequest(
                1,
                Operations::add(Entry::fromArray(
                    'cn=foo,dc=foo,dc=bar',
                    ['gadgetPlain' => self::bytes(11)],
                )),
            ),
        ];
        yield 'an added entry value past its own type limit' => [
            new LdapMessageRequest(
                1,
                Operations::add(Entry::fromArray(
                    'cn=foo,dc=foo,dc=bar',
                    ['gadgetLooser' => self::bytes(21)],
                )),
            ),
        ];
        yield 'a value a modify adds' => [
            new LdapMessageRequest(
                1,
                Operations::modify(
                    'cn=foo,dc=foo,dc=bar',
                    Change::add(
                        'gadgetPlain',
                        'a',
                        self::bytes(11),
                    ),
                ),
            ),
        ];
        yield 'a value a modify replaces with' => [
            new LdapMessageRequest(
                1,
                Operations::modify(
                    'cn=foo,dc=foo,dc=bar',
                    Change::replace(
                        'gadgetPlain;lang-en',
                        self::bytes(11),
                    ),
                ),
            ),
        ];
        yield 'a value a modify deletes' => [
            new LdapMessageRequest(
                1,
                Operations::modify(
                    'cn=foo,dc=foo,dc=bar',
                    Change::delete(
                        'gadgetPlain',
                        self::bytes(11),
                    ),
                ),
            ),
        ];
    }

    /**
     * @return iterable<string, array{LdapMessageRequest}>
     */
    public static function oversizedAssertionProvider(): iterable
    {
        yield 'an equality value' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    'gadgetPlain',
                    self::bytes(11),
                )),
            ),
        ];
        yield 'a value of a type without a definition' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    'gadgetUnknown',
                    self::bytes(11),
                )),
            ),
        ];
        yield 'a value past its own type limit' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    'gadgetLooser',
                    self::bytes(21),
                )),
            ),
        ];
        yield 'a type named by its OID with options' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    '1.30;lang-en',
                    self::bytes(11),
                )),
            ),
        ];
        yield 'a substring fragment' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::substring(
                    'gadgetPlain',
                    'a',
                    'b',
                    self::bytes(11),
                )),
            ),
        ];
        yield 'an extensible match naming no attribute' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::extensible(
                    null,
                    self::bytes(11),
                    '2.5.13.2',
                )),
            ),
        ];
        yield 'a filter nested under NOT and OR' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::or(
                    Filters::present('gadgetPlain'),
                    Filters::not(Filters::greaterThanOrEqual(
                        'gadgetPlain',
                        self::bytes(11),
                    )),
                )),
            ),
        ];
        yield 'a compared value' => [
            new LdapMessageRequest(
                1,
                Operations::compare(
                    'cn=foo,dc=foo,dc=bar',
                    'gadgetPlain',
                    self::bytes(11),
                ),
            ),
        ];
        yield 'an assertion control value' => [
            new LdapMessageRequest(
                1,
                Operations::delete('cn=foo,dc=foo,dc=bar'),
                Controls::assertion(Filters::equal(
                    'gadgetPlain',
                    self::bytes(11),
                )),
            ),
        ];
        yield 'a typedown target under its sort key type' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::present('gadgetPlain')),
                Controls::sort('gadgetLooser'),
                Controls::vlvAssertion(
                    0,
                    10,
                    self::bytes(21),
                ),
            ),
        ];
        yield 'an extensible match naming a rule past the default' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::extensible(
                    'gadgetLooser',
                    self::bytes(15),
                    '2.5.13.1',
                )),
            ),
        ];
        yield 'a typedown target past the default under a sort key naming its own ordering rule' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::present('gadgetPlain')),
                Controls::sort(new SortKey(
                    'gadgetLooser',
                    false,
                    '2.5.13.3',
                )),
                Controls::vlvAssertion(
                    0,
                    10,
                    self::bytes(15),
                ),
            ),
        ];
    }

    #[DataProvider('withinLimitProvider')]
    #[DataProvider('writeWithinLimitProvider')]
    public function test_a_request_carrying_values_within_their_types_limits_passes_through(
        LdapMessageRequest $request,
    ): void {
        $this->subject->process(
            new ServerRequestContext($request),
            $this->next,
        );

        self::assertNotNull($this->next->received);
    }

    /**
     * @return iterable<string, array{LdapMessageRequest}>
     */
    public static function writeWithinLimitProvider(): iterable
    {
        yield 'an added entry value at the default limit' => [
            new LdapMessageRequest(
                1,
                Operations::add(Entry::fromArray(
                    'cn=foo,dc=foo,dc=bar',
                    ['gadgetPlain' => self::bytes(10)],
                )),
            ),
        ];
        yield 'an added entry value within its own type limit' => [
            new LdapMessageRequest(
                1,
                Operations::add(Entry::fromArray(
                    'cn=foo,dc=foo,dc=bar',
                    ['gadgetLooser' => self::bytes(20)],
                )),
            ),
        ];
        yield 'a modify of a type without a limit' => [
            new LdapMessageRequest(
                1,
                Operations::modify(
                    'cn=foo,dc=foo,dc=bar',
                    Change::replace(
                        'gadgetUnbounded',
                        self::bytes(1000),
                    ),
                ),
            ),
        ];
        yield 'a modify deleting a value at the default limit' => [
            new LdapMessageRequest(
                1,
                Operations::modify(
                    'cn=foo,dc=foo,dc=bar',
                    Change::delete(
                        'gadgetPlain',
                        self::bytes(10),
                    ),
                ),
            ),
        ];
    }

    /**
     * @return iterable<string, array{LdapMessageRequest}>
     */
    public static function withinLimitProvider(): iterable
    {
        yield 'a value at the default limit' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    'gadgetPlain',
                    self::bytes(10),
                )),
            ),
        ];
        yield 'a value within its own type limit' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    'gadgetLooser',
                    self::bytes(20),
                )),
            ),
        ];
        yield 'a value of a type without a limit' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    'gadgetUnbounded',
                    self::bytes(1000),
                )),
            ),
        ];
        yield 'a typedown target within its sort key type limit' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::present('gadgetPlain')),
                Controls::sort('gadgetLooser'),
                Controls::vlvAssertion(
                    0,
                    10,
                    self::bytes(20),
                ),
            ),
        ];
        yield 'a request asserting nothing' => [
            new LdapMessageRequest(
                1,
                Operations::delete('cn=foo,dc=foo,dc=bar'),
            ),
        ];
        yield 'an extensible match naming no rule within its attribute limit' => [
            new LdapMessageRequest(
                1,
                Operations::search(Filters::extensible(
                    'gadgetLooser',
                    self::bytes(15),
                    null,
                )),
            ),
        ];
        yield 'an unbind carrying an oversized assertion control' => [
            new LdapMessageRequest(
                1,
                new UnbindRequest(),
                Controls::assertion(Filters::equal(
                    'gadgetPlain',
                    self::bytes(11),
                )),
            ),
        ];
        yield 'an abandon carrying an oversized assertion control' => [
            new LdapMessageRequest(
                1,
                new AbandonRequest(2),
                Controls::assertion(Filters::equal(
                    'gadgetPlain',
                    self::bytes(11),
                )),
            ),
        ];
    }

    public function test_the_refusal_is_answered_with_a_fixed_message(): void
    {
        $this->expectExceptionMessage('A value is larger than the server allows.');

        $this->subject->process(
            new ServerRequestContext(new LdapMessageRequest(
                1,
                Operations::search(Filters::equal(
                    'gadgetPlain',
                    self::bytes(11),
                )),
            )),
            $this->next,
        );
    }

    private static function bytes(int $count): string
    {
        return str_repeat(
            'x',
            $count,
        );
    }
}
