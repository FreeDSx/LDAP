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

namespace FreeDSx\Ldap\Protocol\Bind\Sasl\OptionsBuilder;

use Exception;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramChoice;
use FreeDSx\Ldap\Protocol\Bind\Sasl\Scram\ScramCredentialChooser;
use FreeDSx\Ldap\Server\Backend\Auth\PasswordAuthenticatableInterface;
use FreeDSx\Ldap\Server\Backend\Auth\SaslIdentity;
use FreeDSx\Sasl\Mechanism\MechanismName;
use FreeDSx\Sasl\Options\ChallengeOptionsInterface;
use FreeDSx\Sasl\Options\ScramOptions;

use function preg_match;
use function str_replace;
use function strpos;
use function substr;

/**
 * Builds the server's SCRAM options, choosing the credential at the first message and checking it at the last.
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class ScramMechanismOptionsBuilder implements MechanismOptionsBuilderInterface
{
    use RequireIdentityTrait;

    private ?string $username = null;

    private ?ScramChoice $choice = null;

    public function __construct(
        private readonly PasswordAuthenticatableInterface $handler,
        private readonly ScramCredentialChooser $chooser,
    ) {}

    /**
     * {@inheritDoc}
     */
    public function buildOptions(?string $received, MechanismName $mechanism): ?ChallengeOptionsInterface
    {
        if ($received === null) {
            return null;
        }

        // The name is chosen once, as the exchange's name is taken from its first message.
        if ($this->username === null || $this->choice === null) {
            return $this->clientFirstOptions(
                $received,
                $mechanism,
            );
        }

        return $this->clientFinalOptions(
            $this->username,
            $this->choice,
            $mechanism,
        );
    }

    private function clientFirstOptions(
        string $received,
        MechanismName $mechanism,
    ): ScramOptions {
        $this->username = $this->parseUsername($received);
        $this->choice = $this->chooser->choose(
            $this->username,
            $mechanism,
            $this->identityFor(
                $this->username,
                $mechanism,
            ),
        );
        $this->lacksSecret = $this->choice->isMock();

        return (new ScramOptions())->setCredential($this->choice->credential);
    }

    private function clientFinalOptions(
        string $username,
        ScramChoice $choice,
        MechanismName $mechanism,
    ): ScramOptions {
        if ($choice->isMock()) {
            return (new ScramOptions())->setCredential($choice->credential);
        }

        // A password reset between the rounds must not let the old one finish the bind.
        $identity = $this->identityFor(
            $username,
            $mechanism,
        );

        if ($identity === null || !$choice->isStill($identity)) {
            return (new ScramOptions())->setCredential($choice->unmatchable());
        }
        $this->requireIdentity($identity);

        return (new ScramOptions())->setCredential($choice->credential);
    }

    private function identityFor(
        string $username,
        MechanismName $mechanism,
    ): ?SaslIdentity {
        try {
            return $this->handler->getSaslIdentity(
                $username,
                $mechanism,
            );
        } catch (Exception) {
            return null;
        }
    }

    /**
     * Extracts the username from a SCRAM client-first-message.
     *
     * The client-first-message format is: <gs2-header> <client-first-bare>
     * where gs2-header ends with ',,' and client-first-bare contains 'n=<username>,r=<nonce>'.
     *
     * @throws OperationException if no username can be found.
     */
    private function parseUsername(string $clientFirst): string
    {
        // Strip the GS2 header (everything up to and including ',,').
        $pos = strpos($clientFirst, ',,');
        $bare = $pos !== false ? substr($clientFirst, $pos + 2) : $clientFirst;

        // Extract the 'n=' field. RFC 5802: ',' and '=' are encoded as '=2C' and '=3D'.
        if (preg_match('/(?:^|,)n=([^,]*)/', $bare, $m)) {
            return str_replace(['=2C', '=3D'], [',', '='], $m[1]);
        }

        throw new OperationException(
            'The SCRAM client-first-message did not contain a username.',
            ResultCode::PROTOCOL_ERROR,
        );
    }
}
