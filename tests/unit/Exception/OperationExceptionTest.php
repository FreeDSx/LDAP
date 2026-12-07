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

namespace Tests\Unit\FreeDSx\Ldap\Exception;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class OperationExceptionTest extends TestCase
{
    private OperationException $subject;

    protected function setUp(): void
    {
        $this->subject = new OperationException();
    }

    public function test_it_should_have_a_default_code_of_operations_error(): void
    {
        self::assertSame(
            ResultCode::OPERATIONS_ERROR,
            $this->subject->getCode(),
        );
    }

    public function test_it_should_get_the_code_short_string(): void
    {
        self::assertSame(
            'operationsError',
            $this->subject->getCodeShort(),
        );
    }

    public function test_it_should_get_the_code_description(): void
    {
        self::assertSame(
            ResultCode::MEANING_DESCRIPTION[ResultCode::OPERATIONS_ERROR],
            $this->subject->getCodeDescription(),
        );
    }

    public function test_it_should_generate_a_message_if_none_was_provided(): void
    {
        self::assertSame(
            'The result code 1 was thrown (operationsError). Indicates that the operation is not properly sequenced with relation to other operations (of same or different type).',
            $this->subject->getMessage(),
        );
    }

    public function test_matched_dn_is_null_by_default(): void
    {
        self::assertNull($this->subject->getMatchedDn());
    }

    public function test_matched_dn_is_returned_when_provided(): void
    {
        $dn = new Dn('dc=example,dc=com');
        $exception = new OperationException(
            'No such object',
            ResultCode::NO_SUCH_OBJECT,
            null,
            $dn,
        );

        self::assertSame(
            $dn,
            $exception->getMatchedDn(),
        );
    }

    #[DataProvider('relayedDiagnosticDataProvider')]
    public function test_a_relayed_result_tells_the_client_its_diagnostic_as_received(string $diagnostic): void
    {
        $exception = OperationException::relayed(
            $diagnostic,
            ResultCode::BUSY,
        );

        self::assertSame(
            $diagnostic,
            $exception->getDiagnostic(),
        );
    }

    /**
     * @return array<string, array{string}>
     */
    public static function relayedDiagnosticDataProvider(): array
    {
        return [
            'empty' => [''],
            'zero' => ['0'],
            'text' => ['Server is busy.'],
        ];
    }

    public function test_a_relayed_result_without_a_diagnostic_still_has_a_readable_message(): void
    {
        $exception = OperationException::relayed(
            '',
            ResultCode::BUSY,
        );

        self::assertStringStartsWith(
            'The result code 51 was thrown',
            $exception->getMessage(),
        );
    }

    public function test_a_relayed_result_keeps_its_matched_dn_and_controls(): void
    {
        $dn = new Dn('dc=example,dc=com');
        $controls = new ControlBag(new Control(Control::OID_PAGING));

        $exception = OperationException::relayed(
            '',
            ResultCode::NO_SUCH_OBJECT,
            $dn,
            $controls,
        );

        self::assertSame(
            [$dn, $controls],
            [$exception->getMatchedDn(), $exception->controls()],
        );
    }
}
