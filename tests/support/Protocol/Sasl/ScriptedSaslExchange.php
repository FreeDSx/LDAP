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

namespace Tests\Support\FreeDSx\Ldap\Protocol\Sasl;

use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Sasl\Challenge\ChallengeInterface;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ChallengeOptionsInterface;
use FreeDSx\Sasl\Options\DigestMD5Options;
use FreeDSx\Sasl\Options\ScramOptions;
use FreeDSx\Sasl\Sasl;

/**
 * The server side of one SASL bind, accepted whatever the client sends.
 */
final class ScriptedSaslExchange
{
    private readonly ChallengeInterface $challenge;

    private bool $isAccepted;

    public function __construct(
        private readonly MechanismName $mechanism,
        private readonly ScriptedServerProof $proof,
        private readonly string $password,
    ) {
        $this->challenge = (new Sasl())
            ->get($mechanism)
            ->challenge(serverMode: true);
        $this->isAccepted = $proof === ScriptedServerProof::MissingWithTheWholeExchange;
    }

    public function answer(?string $credentials): BindResponse
    {
        if ($this->isAccepted) {
            return $this->respond(ResultCode::SUCCESS);
        }
        $context = $this->challenge->challenge(
            $credentials,
            $this->options(),
        );
        if (!$context->isComplete()) {
            return $this->respond(
                ResultCode::SASL_BIND_IN_PROGRESS,
                $context->getResponse(),
            );
        }
        $this->isAccepted = true;

        return match ($this->proof) {
            ScriptedServerProof::WithTheSuccess => $this->respond(
                ResultCode::SUCCESS,
                $context->getResponse(),
            ),
            ScriptedServerProof::AheadOfTheSuccess => $this->respond(
                ResultCode::SASL_BIND_IN_PROGRESS,
                $context->getResponse(),
            ),
            ScriptedServerProof::Wrong => $this->respond(
                ResultCode::SUCCESS,
                $this->wrongProof(),
            ),
            default => $this->respond(ResultCode::SUCCESS),
        };
    }

    private function options(): ChallengeOptionsInterface
    {
        return $this->mechanism->isScram()
            ? (new ScramOptions())->setPassword($this->password)
            : (new DigestMD5Options())->setPassword($this->password);
    }

    private function wrongProof(): string
    {
        return $this->mechanism->isScram()
            ? 'v=' . base64_encode(str_repeat('0', 32))
            : 'rspauth=' . str_repeat('0', 32);
    }

    private function respond(
        int $resultCode,
        ?string $credentials = null,
    ): BindResponse {
        return new BindResponse(
            new LdapResult($resultCode),
            $credentials,
        );
    }
}
