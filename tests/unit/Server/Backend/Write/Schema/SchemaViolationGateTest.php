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

namespace Tests\Unit\FreeDSx\Ldap\Server\Backend\Write\Schema;

use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Entry\Change;
use FreeDSx\Ldap\Entry\Entry;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Schema\SchemaValidationMode;
use FreeDSx\Ldap\Server\Backend\Write\Command\UpdateCommand;
use FreeDSx\Ldap\Server\Backend\Write\Schema\SchemaViolationGate;
use FreeDSx\Ldap\Server\Backend\Write\WriteContext;
use FreeDSx\Ldap\Server\Token\BindToken;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

use function sprintf;
use function str_replace;
use function strtolower;
use function substr;

final class SchemaViolationGateTest extends TestCase
{
    use ServerContainerTrait;

    private const FINGERPRINT = 'freeDSxCertificateFingerprint';

    public function test_a_certificate_fingerprint_is_accepted_as_openssl_prints_it(): void
    {
        $this->expectNotToPerformAssertions();

        $this->gate(SchemaValidationMode::Strict)->assertAddAllowed(
            $this->person([
                self::FINGERPRINT => [
                    TestCertificate::User->fingerprint(),
                    TestCertificate::Nobody->fingerprint(),
                ],
            ]),
            $this->context(),
        );
    }

    #[DataProvider('unusableFingerprintProvider')]
    public function test_a_certificate_fingerprint_in_any_other_form_is_refused_on_an_add(
        SchemaValidationMode $mode,
        string $fingerprint,
    ): void {
        $this->expectConstraintViolation();

        $this->gate($mode)->assertAddAllowed(
            $this->person([self::FINGERPRINT => [$fingerprint]]),
            $this->context(),
        );
    }

    #[DataProvider('unusableFingerprintProvider')]
    public function test_a_certificate_fingerprint_in_any_other_form_is_refused_on_a_modify(
        SchemaValidationMode $mode,
        string $fingerprint,
    ): void {
        $updated = $this->person([self::FINGERPRINT => [$fingerprint]]);

        $this->expectConstraintViolation();

        $this->gate($mode)->assertModifyAllowed(
            new UpdateCommand(
                $updated->getDn(),
                [
                    Change::add(
                        self::FINGERPRINT,
                        $fingerprint,
                    ),
                ],
            ),
            $updated,
            $this->context(),
            0,
        );
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, string}>
     */
    public static function unusableFingerprintProvider(): iterable
    {
        $fingerprint = TestCertificate::User->fingerprint();

        foreach (SchemaValidationMode::cases() as $mode) {
            yield "no colons under {$mode->name}" => [
                $mode,
                str_replace(
                    ':',
                    '',
                    $fingerprint,
                ),
            ];
            yield "lower case under {$mode->name}" => [
                $mode,
                strtolower($fingerprint),
            ];
            yield "the length of SHA-1 under {$mode->name}" => [
                $mode,
                substr(
                    $fingerprint,
                    0,
                    59,
                ),
            ];
            yield "the whole line openssl prints under {$mode->name}" => [
                $mode,
                'sha256 Fingerprint=' . $fingerprint,
            ];
            yield "a trailing line break under {$mode->name}" => [
                $mode,
                $fingerprint . "\n",
            ];
        }
    }

    #[DataProvider('credentialUnderAnOptionProvider')]
    public function test_a_credential_under_an_option_is_refused(
        SchemaValidationMode $mode,
        string $attribute,
        string $value,
    ): void {
        $this->expectConstraintViolation();
        $this->expectExceptionMessage(sprintf(
            'Attribute options are not allowed on %s.',
            $attribute,
        ));

        $this->gate($mode)->assertAddAllowed(
            $this->person([$attribute . ';x-old' => [$value]]),
            $this->context(),
        );
    }

    /**
     * @return iterable<string, array{SchemaValidationMode, string, string}>
     */
    public static function credentialUnderAnOptionProvider(): iterable
    {
        foreach (SchemaValidationMode::cases() as $mode) {
            yield "a password under {$mode->name}" => [
                $mode,
                'userPassword',
                'secret',
            ];
            yield "a fingerprint under {$mode->name}" => [
                $mode,
                self::FINGERPRINT,
                TestCertificate::User->fingerprint(),
            ];
        }
    }

    private function gate(SchemaValidationMode $mode): SchemaViolationGate
    {
        $options = $this->makeServerOptions();
        $options->getSchemaConfig()->setValidationMode($mode);

        return $this->fromContainer(
            SchemaViolationGate::class,
            options: $options,
        );
    }

    /**
     * @param array<string, list<string>> $attributes
     */
    private function person(array $attributes): Entry
    {
        return Entry::fromArray(
            'cn=Alice,dc=example,dc=com',
            [
                'objectClass' => ['person'],
                'cn' => ['Alice'],
                'sn' => ['Smith'],
                ...$attributes,
            ],
        );
    }

    private function context(): WriteContext
    {
        return new WriteContext(
            BindToken::fromDn('cn=admin,dc=example,dc=com'),
            new ControlBag(),
        );
    }

    private function expectConstraintViolation(): void
    {
        $this->expectException(OperationException::class);
        $this->expectExceptionCode(ResultCode::CONSTRAINT_VIOLATION);
    }
}
