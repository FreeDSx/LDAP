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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Operation;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Attribute;
use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\HashCostCeiling;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageService;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordStorage\PasswordStorageServices;
use FreeDSx\Ldap\Server\Backend\Write\BulkLoadOptions;
use FreeDSx\Ldap\Server\Backend\Write\Operation\PasswordStorageEncoder;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Config\PasswordHashLimits;
use FreeDSx\Ldap\Server\Config\PasswordStorage;
use FreeDSx\Ldap\Server\Token\AnonToken;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Server\Backend\Auth\FixedPasswordStorageSelector;

use function str_repeat;

final class PasswordStorageEncoderTest extends TestCase
{
    private const USER_DN = 'cn=user,dc=foo,dc=bar';

    private PasswordStorageService $passwordStorage;

    private PasswordStorageEncoder $subject;

    protected function setUp(): void
    {
        $this->passwordStorage = $this->serviceFor(PasswordStorage::bcrypt(4));
        $this->subject = $this->encoderWith(
            $this->passwordStorage,
            $this->passwordStorage,
        );
    }

    public function test_it_encodes_a_supplied_cleartext_value(): void
    {
        $entry = $this->userWith('secret');

        $this->subject->encode(
            $entry,
            [],
            $this->clientContext(),
        );

        $stored = $entry->get('userPassword')?->firstValue() ?? '';
        self::assertTrue($this->passwordStorage->hasScheme($stored));
        self::assertTrue($this->passwordStorage->verify(
            'secret',
            $stored,
        ));
    }

    public function test_it_leaves_a_pre_hashed_value_untouched(): void
    {
        $hashed = '{SSHA}c2FsdGVkaGFzaA==';
        $entry = $this->userWith($hashed);

        $this->subject->encode(
            $entry,
            [],
            $this->clientContext(),
        );

        self::assertSame(
            $hashed,
            $entry->get('userPassword')?->firstValue(),
        );
    }

    public function test_it_leaves_an_empty_value_untouched(): void
    {
        $entry = $this->userWith('');

        $this->subject->encode(
            $entry,
            [],
            $this->clientContext(),
        );

        self::assertSame(
            [''],
            $entry->get('userPassword')?->getValues(),
        );
    }

    public function test_a_client_write_uses_the_scheme_the_selector_returns(): void
    {
        $entry = $this->userWith('secret');
        $encoder = $this->encoderWith(
            $this->passwordStorage,
            $this->serviceFor(PasswordStorage::clear()),
        );

        $encoder->encode(
            $entry,
            [],
            $this->clientContext(),
        );

        self::assertSame(
            '{CLEAR}secret',
            $entry->get('userPassword')?->firstValue(),
        );
    }

    public function test_a_bulk_load_uses_the_default_scheme_not_the_selector(): void
    {
        $entry = $this->userWith('secret');
        $encoder = $this->encoderWith(
            $this->serviceFor(PasswordStorage::clear()),
            $this->passwordStorage,
        );

        $encoder->encode(
            $entry,
            [],
            $this->bulkContext(),
        );

        self::assertSame(
            '{CLEAR}secret',
            $entry->get('userPassword')?->firstValue(),
        );
    }

    public function test_it_encodes_only_the_newly_supplied_value_among_many(): void
    {
        $entry = $this->userWith(
            'held',
            'fresh',
        );

        $this->subject->encode(
            $entry,
            ['held'],
            $this->clientContext(),
        );

        $values = $entry->get('userPassword')?->getValues() ?? [];
        self::assertSame(
            'held',
            $values[0] ?? null,
        );
        self::assertTrue($this->passwordStorage->verify(
            'fresh',
            $values[1] ?? '',
        ));
    }

    public function test_it_refuses_a_value_the_scheme_cannot_encode(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $this->subject->encode(
            $this->userWith(str_repeat(
                'a',
                73,
            )),
            [],
            $this->clientContext(),
        );
    }

    public function test_it_refuses_a_value_the_scram_scheme_cannot_encode(): void
    {
        $scram = $this->serviceFor(PasswordStorage::scramSha256(4096));

        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);

        $encoder = $this->encoderWith(
            $scram,
            $scram,
        );

        $encoder->encode(
            $this->userWith("pass\x07word"),
            [],
            $this->clientContext(),
        );
    }

    private function userWith(string ...$passwords): Entry
    {
        return new Entry(
            new Dn(self::USER_DN),
            new Attribute(
                'userPassword',
                ...$passwords,
            ),
        );
    }

    private function encoderWith(
        PasswordStorageService $default,
        PasswordStorageService $selected,
    ): PasswordStorageEncoder {
        return new PasswordStorageEncoder(
            new PasswordStorageServices(
                $default,
                [],
            ),
            new FixedPasswordStorageSelector($selected),
        );
    }

    private function clientContext(): WriteContext
    {
        return new WriteContext(
            new AnonToken(),
            new ControlBag(),
        );
    }

    private function bulkContext(): WriteContext
    {
        return WriteContext::bulkLoad(
            new AnonToken(),
            new ControlBag(),
            new BulkLoadOptions(),
        );
    }

    private function serviceFor(PasswordStorage $storage): PasswordStorageService
    {
        return new PasswordStorageService(
            $storage,
            new HashCostCeiling(
                new PasswordHashLimits(),
                $storage,
            ),
        );
    }
}
