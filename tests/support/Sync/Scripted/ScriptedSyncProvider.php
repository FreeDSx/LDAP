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

namespace Tests\Support\FreeDSx\Ldap\Sync\Scripted;

use FreeDSx\Asn1\Exception\PartialPduException;
use FreeDSx\Ldap\Control\Sync\SyncDoneControl;
use FreeDSx\Ldap\Control\Sync\SyncRequestControl;
use FreeDSx\Ldap\Operation\LdapResult;
use FreeDSx\Ldap\Operation\Request\BindRequest;
use FreeDSx\Ldap\Operation\Request\CancelRequest;
use FreeDSx\Ldap\Operation\Request\SearchRequest;
use FreeDSx\Ldap\Operation\Request\UnbindRequest;
use FreeDSx\Ldap\Operation\Response\BindResponse;
use FreeDSx\Ldap\Operation\Response\ExtendedResponse;
use FreeDSx\Ldap\Operation\Response\SearchResultDone;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\Decoder\RequestMessageDecoder;
use FreeDSx\Ldap\Protocol\LdapEncoder;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Server\Configuration\Directory\ConfigDn;
use Tests\Support\FreeDSx\Ldap\Server\Command\ServerLauncher;
use FreeDSx\Ldap\Protocol\LdapMessageResponse;
use RuntimeException;

/**
 * A minimal RFC 4533 provider that accepts any bind and answers each sync search from a scenario.
 */
final class ScriptedSyncProvider
{
    public const CANCELED_COOKIE = 'canceled';

    private const SHARED_COOKIE = 'shared';

    /**
     * @var array<int, resource>
     */
    private array $connections = [];

    /**
     * @var array<int, string>
     */
    private array $buffers = [];

    public function __construct(
        private readonly ScriptedSyncScenarioInterface $scenario,
        private readonly LdapEncoder $encoder,
        private readonly RequestMessageDecoder $decoder,
    ) {}

    public function run(int $port): never
    {
        $listener = stream_socket_server(
            'tcp://127.0.0.1:' . $port,
            $errorCode,
            $errorMessage,
        );
        if ($listener === false) {
            throw new RuntimeException(sprintf(
                'The scripted provider could not listen on port %d: %s',
                $port,
                $errorMessage,
            ));
        }
        fwrite(
            STDOUT,
            ServerLauncher::READY_MARKER . PHP_EOL,
        );

        while (true) {
            $this->serve($listener);
        }
    }

    /**
     * @param resource $listener
     */
    private function serve($listener): void
    {
        $read = [
            ...array_values($this->connections),
            $listener,
        ];
        $write = null;
        $except = null;
        if (@stream_select($read, $write, $except, null) === false) {
            return;
        }

        foreach ($read as $socket) {
            if ($socket === $listener) {
                $this->accept($listener);
            } else {
                $this->receive($socket);
            }
        }
    }

    /**
     * @param resource $listener
     */
    private function accept($listener): void
    {
        $socket = @stream_socket_accept(
            $listener,
            0,
        );
        if ($socket === false) {
            return;
        }

        $this->connections[get_resource_id($socket)] = $socket;
        $this->buffers[get_resource_id($socket)] = '';
    }

    /**
     * @param resource $socket
     */
    private function receive($socket): void
    {
        $id = get_resource_id($socket);
        $data = @fread(
            $socket,
            65536,
        );
        if ($data === false || ($data === '' && feof($socket))) {
            $this->close($socket);

            return;
        }

        $this->buffers[$id] .= $data;
        foreach ($this->drain($id) as $message) {
            if (!isset($this->connections[$id])) {
                return;
            }
            $this->answer(
                $socket,
                $message,
            );
        }
    }

    /**
     * @return list<LdapMessageRequest>
     */
    private function drain(int $id): array
    {
        $messages = [];
        while ($this->buffers[$id] !== '') {
            try {
                $pdu = $this->encoder->decode($this->buffers[$id]);
            } catch (PartialPduException) {
                break;
            }
            $this->buffers[$id] = substr(
                $this->buffers[$id],
                (int) $this->encoder->getLastPosition(),
            );
            $messages[] = $this->decoder->decode($pdu);
        }

        return $messages;
    }

    /**
     * @param resource $socket
     */
    private function answer(
        $socket,
        LdapMessageRequest $message,
    ): void {
        $request = $message->getRequest();
        if ($request instanceof BindRequest) {
            $this->send(
                $socket,
                new LdapMessageResponse(
                    $message->getMessageId(),
                    new BindResponse(new LdapResult(ResultCode::SUCCESS)),
                ),
            );

            return;
        }
        if ($request instanceof UnbindRequest) {
            $this->close($socket);

            return;
        }
        if ($request instanceof CancelRequest) {
            $this->cancel(
                $socket,
                $message->getMessageId(),
                $request->getMessageId(),
            );

            return;
        }

        $sync = $message->controls()->getByClass(SyncRequestControl::class);

        if (!$request instanceof SearchRequest || $sync === null) {
            return;
        }

        $base = $request->getBaseDn();
        $this->play(
            $socket,
            $base !== null && ConfigDn::Shared->contains($base)
                ? $this->sharedReply(
                    $message->getMessageId(),
                    $sync->getCookie(),
                )
                : $this->scenario->reply(
                    $message->getMessageId(),
                    $sync->getCookie(),
                ),
        );
    }

    private function sharedReply(
        int $messageId,
        ?string $cookie,
    ): ScriptedSyncReply {
        if ($this->scenario instanceof ScriptedSharedConfigurationInterface) {
            return $this->scenario->replyShared(
                $messageId,
                $cookie,
            );
        }

        $messages = new ScriptedSyncMessages($messageId);

        return ScriptedSyncReply::thenHold(
            ...ScriptedSharedSections::adds($messages),
            ...[
                $messages->refreshPresent(
                    true,
                    self::SHARED_COOKIE,
                ),
            ],
        );
    }

    /**
     * Ends the canceled sync with a cookie past what the client handled, as a provider that read ahead would.
     *
     * @param resource $socket
     */
    private function cancel(
        $socket,
        int $cancelId,
        int $canceledId,
    ): void {
        $this->send(
            $socket,
            new LdapMessageResponse(
                $canceledId,
                new SearchResultDone(ResultCode::CANCELED),
                new SyncDoneControl(self::CANCELED_COOKIE),
            ),
        );
        $this->send(
            $socket,
            new LdapMessageResponse(
                $cancelId,
                new ExtendedResponse(new LdapResult(ResultCode::SUCCESS)),
            ),
        );
    }

    /**
     * @param resource $socket
     */
    private function play(
        $socket,
        ScriptedSyncReply $reply,
    ): void {
        foreach ($reply->messages as $message) {
            $this->send(
                $socket,
                $message,
            );
        }
        if ($reply->close) {
            $this->close($socket);
        }
    }

    /**
     * @param resource $socket
     */
    private function send(
        $socket,
        LdapMessageResponse $message,
    ): void {
        @fwrite(
            $socket,
            $this->encoder->encode($message->toAsn1()),
        );
    }

    /**
     * @param resource $socket
     */
    private function close($socket): void
    {
        $id = get_resource_id($socket);
        unset(
            $this->connections[$id],
            $this->buffers[$id],
        );
        fclose($socket);
    }
}
