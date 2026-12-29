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

namespace Tests\Unit\FreeDSx\Ldap\Server\Initialization\Requirement;

use FreeDSx\Ldap\Exception\RuntimeException;
use FreeDSx\Ldap\Server\Config\ClientCertificates;
use FreeDSx\Ldap\Server\Config\NetworkConfig;
use FreeDSx\Ldap\Server\Initialization\Requirement\ClientCertificatesRequirement;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Tests\Support\FreeDSx\Ldap\TestCertificate;

final class ClientCertificatesRequirementTest extends TestCase
{
    private NetworkConfig $network;

    private ClientCertificatesRequirement $subject;

    protected function setUp(): void
    {
        $this->network = (new NetworkConfig())->setClientCertificates(ClientCertificates::Optional);
        $this->subject = new ClientCertificatesRequirement($this->network);
    }

    #[DataProvider('unusableCaFileProvider')]
    public function test_a_ca_file_without_a_certificate_is_refused(?string $caFile): void
    {
        $this->network->setSslCaCert($caFile);

        $this->expectException(RuntimeException::class);
        $this->expectExceptionMessage('Client certificates cannot be verified.');

        $this->subject->assertMet();
    }

    /**
     * @return iterable<string, array{?string}>
     */
    public static function unusableCaFileProvider(): iterable
    {
        yield 'none set' => [null];
        yield 'a missing file' => [__DIR__ . '/missing-ca.pem'];
        yield 'a directory' => [__DIR__];
        yield 'a file with no certificate in it' => [__FILE__];
        yield 'a URL of a file with a certificate' => ['file://' . TestCertificate::CA];
    }

    public function test_a_ca_file_with_a_certificate_is_accepted(): void
    {
        $this->network->setSslCaCert(TestCertificate::CA);

        $this->expectNotToPerformAssertions();

        $this->subject->assertMet();
    }

    public function test_no_ca_file_is_needed_when_clients_are_not_asked_for_certificates(): void
    {
        $this->network->setClientCertificates(ClientCertificates::None);

        $this->expectNotToPerformAssertions();

        $this->subject->assertMet();
    }
}
