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

namespace FreeDSx\Ldap\Protocol\Queue\Response;

use FreeDSx\Ldap\Exception\MessageDecodeException;
use FreeDSx\Ldap\Protocol\DecodeFailureOutcome;
use FreeDSx\Ldap\Protocol\DecodeFailureResponder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;

/**
 * Reads the connection for a signal aimed at the stream going out.
 *
 * @internal
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class SignalPoller
{
    public function __construct(
        private DecodeFailureResponder $decodeFailures,
        private OutOfSequenceResponder $outOfSequence,
    ) {}

    /**
     * A request behind a persistent stream is refused at once; behind any other it waits, unless read-ahead is full.
     *
     * @throws MessageDecodeException When the message cannot be answered at all.
     */
    public function poll(
        QueueWriterConfig $config,
        int $messageId,
    ): ?LdapMessageRequest {
        try {
            return $config->persistent
                ? $this->outOfSequence->signalOrRefuse($messageId)
                : $this->outOfSequence->signalOrBuffer($messageId);
        } catch (MessageDecodeException $e) {
            if ($this->decodeFailures->answer($e) !== DecodeFailureOutcome::Unanswerable) {
                return null;
            }

            throw $e;
        }
    }
}
