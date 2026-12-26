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

namespace Tests\Integration\FreeDSx\Ldap\Security;

use FreeDSx\Ldap\Exception\BindException;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Sasl\Exception\SaslException;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ChallengeOptionsInterface;
use FreeDSx\Sasl\Options\DigestMD5Options;
use FreeDSx\Sasl\Options\ScramOptions;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\Integration\FreeDSx\Ldap\ServerTestCase;
use Tests\Support\FreeDSx\Ldap\Protocol\Sasl\ScriptedServerProof;

final class SaslServerProofTest extends ServerTestCase
{
    public function setUp(): void
    {
        $this->setServerMode('ldap-sasl-proof');

        parent::setUp();
    }

    #[DataProvider('provenBinds')]
    public function testABindSucceedsWhenTheServerProvesItKnowsThePassword(
        MechanismName $mechanism,
        ChallengeOptionsInterface $options,
        ScriptedServerProof $proof,
    ): void {
        $this->startServer($proof);

        $response = $this->ldapClient()->bindSasl(
            $options,
            $mechanism,
        )->getResponse();

        self::assertInstanceOf(
            BindResponse::class,
            $response,
        );
        self::assertSame(
            ResultCode::SUCCESS,
            $response->getResultCode(),
        );
    }

    /**
     * @return iterable<string, array{MechanismName, ChallengeOptionsInterface, ScriptedServerProof}>
     */
    public static function provenBinds(): iterable
    {
        yield from self::bindsWith(
            ScriptedServerProof::WithTheSuccess,
            ScriptedServerProof::AheadOfTheSuccess,
        );
    }

    #[DataProvider('unprovenBinds')]
    public function testABindIsRefusedAndItsConnectionClosedWhenTheServerDoesNotProveItKnowsThePassword(
        MechanismName $mechanism,
        ChallengeOptionsInterface $options,
        ScriptedServerProof $proof,
    ): void {
        $this->startServer($proof);

        try {
            $this->ldapClient()->bindSasl(
                $options,
                $mechanism,
            );
            self::fail('The bind should have been refused.');
        } catch (BindException $e) {
            self::assertSame(
                'The server accepted the SASL bind without proving that it knows the password.',
                $e->getMessage(),
            );
        }

        self::assertFalse($this->ldapClient()->isConnected());
    }

    /**
     * @return iterable<string, array{MechanismName, ChallengeOptionsInterface, ScriptedServerProof}>
     */
    public static function unprovenBinds(): iterable
    {
        yield from self::bindsWith(
            ScriptedServerProof::Missing,
            ScriptedServerProof::MissingWithTheWholeExchange,
        );
    }

    #[DataProvider('wronglyProvenBinds')]
    public function testABindIsRefusedAndItsConnectionClosedWhenTheProofOfTheServerIsWrong(
        MechanismName $mechanism,
        ChallengeOptionsInterface $options,
        ScriptedServerProof $proof,
    ): void {
        $this->startServer($proof);
        $failure = null;

        try {
            $this->ldapClient()->bindSasl(
                $options,
                $mechanism,
            );
        } catch (SaslException $e) {
            $failure = $e;
        }

        self::assertNotNull($failure);
        self::assertFalse($this->ldapClient()->isConnected());
    }

    /**
     * @return iterable<string, array{MechanismName, ChallengeOptionsInterface, ScriptedServerProof}>
     */
    public static function wronglyProvenBinds(): iterable
    {
        yield from self::bindsWith(ScriptedServerProof::Wrong);
    }

    /**
     * @return iterable<string, array{MechanismName, ChallengeOptionsInterface, ScriptedServerProof}>
     */
    private static function bindsWith(ScriptedServerProof ...$proofs): iterable
    {
        foreach ($proofs as $proof) {
            yield 'SCRAM-SHA-256, ' . $proof->value => [
                MechanismName::SCRAM_SHA256,
                (new ScramOptions())->setUsername('user')->setPassword('12345'),
                $proof,
            ];
            yield 'DIGEST-MD5, ' . $proof->value => [
                MechanismName::DIGEST_MD5,
                (new DigestMD5Options())->setUsername('user')->setPassword('12345')->setHost('localhost'),
                $proof,
            ];
        }
    }

    private function startServer(ScriptedServerProof $proof): void
    {
        $this->createServerProcess(
            'tcp',
            ['--proof=' . $proof->value],
        );
    }
}
