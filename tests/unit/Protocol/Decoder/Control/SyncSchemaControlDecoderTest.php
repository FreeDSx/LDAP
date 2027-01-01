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

namespace Tests\Unit\FreeDSx\Ldap\Protocol\Decoder\Control;

use FreeDSx\Asn1\Asn1;
use FreeDSx\Asn1\Type\AbstractType;
use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\Sync\SyncSchemaControl;
use FreeDSx\Ldap\Exception\ProtocolException;
use FreeDSx\Ldap\Protocol\Decoder\Control\SyncSchemaControlDecoder;
use FreeDSx\Ldap\Protocol\Decoder\DecodeContext;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\Protocol\EncodedControlTrait;
use Tests\Support\FreeDSx\Ldap\ServerContainerTrait;

final class SyncSchemaControlDecoderTest extends TestCase
{
    use EncodedControlTrait;
    use ServerContainerTrait;

    private SyncSchemaControlDecoder $subject;

    private DecodeContext $context;

    protected function setUp(): void
    {
        $this->subject = $this->fromContainer(SyncSchemaControlDecoder::class);
        $this->context = new DecodeContext();
    }

    public function test_an_encoded_control_is_read_back(): void
    {
        $control = $this->subject->decode(
            (new SyncSchemaControl('abc123'))->toAsn1(),
            $this->context,
        );

        self::assertSame(
            [Control::OID_SYNC_SCHEMA, 'abc123', true],
            [
                $control->getTypeOid(),
                $control->getFingerprint(),
                $control->getCriticality(),
            ],
        );
    }

    /**
     * @param AbstractType<mixed> $value
     */
    #[DataProvider('malformedProvider')]
    public function test_a_malformed_value_is_refused(AbstractType $value): void
    {
        $this->expectException(ProtocolException::class);
        $this->expectExceptionMessage('The sync schema control is malformed.');

        $this->subject->decode(
            self::encodedControl(
                Control::OID_SYNC_SCHEMA,
                $value,
            ),
            $this->context,
        );
    }

    /**
     * @return array<string, array{AbstractType<mixed>}>
     */
    public static function malformedProvider(): array
    {
        return [
            'no sequence' => [Asn1::octetString('abc123')],
            'no fingerprint' => [Asn1::sequence()],
            'a fingerprint of another type' => [Asn1::sequence(Asn1::integer(1))],
        ];
    }
}
