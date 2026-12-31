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

namespace FreeDSx\Ldap\Protocol\Session;

use FreeDSx\Asn1\Exception\EncoderException;
use FreeDSx\Ldap\Container\OpenedSession;
use FreeDSx\Ldap\Exception\SessionNotResumedException;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\RequestDispatcher;
use Throwable;

/**
 * Dispatches the requests of a session that can switch to another configuration between two of them.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
class SwitchableDispatcher
{
    private ?SessionResumerInterface $next = null;

    public function __construct(
        private RequestDispatcher $dispatcher,
        private readonly OpenedSession $session,
    ) {}

    /**
     * Has the session switch before its next request.
     */
    public function switchTo(SessionResumerInterface $resumer): void
    {
        $this->next = $resumer;
    }

    /**
     * @throws EncoderException
     * @throws SessionNotResumedException
     */
    public function dispatch(LdapMessageRequest $message): void
    {
        $this->resume();
        $this->dispatcher->dispatch($message);
    }

    /**
     * @throws SessionNotResumedException
     */
    private function resume(): void
    {
        // A signal can ask for another switch while this one is under way.
        while ($this->next !== null) {
            $resumer = $this->next;
            $this->next = null;

            try {
                $this->dispatcher = $resumer->resume($this->session);
            } catch (Throwable $e) {
                throw new SessionNotResumedException($e);
            }
        }
    }
}
