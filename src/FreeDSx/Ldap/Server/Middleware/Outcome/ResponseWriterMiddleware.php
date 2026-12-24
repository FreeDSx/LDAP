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

namespace FreeDSx\Ldap\Server\Middleware\Outcome;

use FreeDSx\Ldap\Entry\Dn;
use FreeDSx\Ldap\Exception\InvalidArgumentException;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Exception\UnexpectedValueException;
use FreeDSx\Ldap\Operation\Request\RequestInterface;
use FreeDSx\Ldap\Protocol\Factory\ResponseFactory;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseWriter;
use FreeDSx\Ldap\Server\AccessControl\MatchedDnFilter;
use FreeDSx\Ldap\Server\AccessControl\OperationTargetDn;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareHandlerInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\MiddlewareInterface;
use FreeDSx\Ldap\Server\Middleware\Pipeline\ServerRequestContext;
use FreeDSx\Ldap\Server\Operation\FailedOperationResult;
use FreeDSx\Ldap\Server\Operation\FailureAnswerTrait;
use Throwable;

use function array_slice;
use function count;
use function implode;

/**
 * The single sink: drains the response stream to the queue, rendering any thrown failure as its response.
 *
 * A streaming handler runs during the drain, so mid-stream failures are answered here too (a partial stream is followed by its error terminal).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final readonly class ResponseWriterMiddleware implements MiddlewareInterface
{
    use FailureAnswerTrait;

    public function __construct(
        private ResponseWriter $writer,
        private MatchedDnFilter $matchedDnFilter,
        private ResponseFactory $responseFactory = new ResponseFactory(),
    ) {}

    public function process(
        ServerRequestContext $context,
        MiddlewareHandlerInterface $next,
    ): ResponseStream {
        $messageId = $context->message->getMessageId();

        try {
            $outcome = $this->writer->write(
                $next->handle($context),
                $messageId,
            );
        } catch (Throwable $e) {
            $failure = $this->answerFor($e);

            if ($failure === null) {
                throw $e;
            }

            $outcome = $this->writer->write(
                $this->errorStream($context, $failure),
                $messageId,
            );
        }

        return ResponseStream::resolved($outcome);
    }

    private function errorStream(
        ServerRequestContext $context,
        OperationException $exception,
    ): ResponseStream {
        return ResponseStream::of(
            [$this->responseFactory->getStandardResponse(
                $context->message,
                $exception->getCode(),
                $exception->getDiagnostic(),
                $this->matchedDnFilter->filter(
                    self::asProvided(
                        $exception->getMatchedDn(),
                        $context->message->getRequest(),
                    ),
                    $context->tokenOrFail(),
                ),
                [],
                ...$exception->controls()->toArray(),
            )],
            new FailedOperationResult(
                $context->message,
                $exception,
            ),
        );
    }

    /**
     * RFC 4511 4.1.9: the matchedDN is a truncated form of the provided name, in the spelling the request used.
     */
    private static function asProvided(
        ?Dn $matchedDn,
        RequestInterface $request,
    ): ?Dn {
        if ($matchedDn === null) {
            return null;
        }

        $matched = $matchedDn->normalizedString();

        try {
            $matchedCount = count($matchedDn->normalize()->toArray());
        } catch (InvalidArgumentException|UnexpectedValueException) {
            return $matchedDn;
        }

        foreach (OperationTargetDn::named($request) as $provided) {
            $truncated = self::truncatedTo(
                $provided,
                $matched,
                $matchedCount,
            );

            if ($truncated !== null) {
                return $truncated;
            }
        }

        return $matchedDn;
    }

    /**
     * The provided DN, or the ancestor of it, that names the same entry as the matched one.
     */
    private static function truncatedTo(
        Dn $provided,
        string $matched,
        int $matchedCount,
    ): ?Dn {
        if ($matchedCount === 0) {
            return $provided->isRootDse()
                ? $provided
                : null;
        }

        try {
            $pieces = $provided->toArray();
        } catch (InvalidArgumentException|UnexpectedValueException) {
            return null;
        }

        $providedCount = count($pieces);

        if ($providedCount < $matchedCount) {
            return null;
        }

        if ($providedCount === $matchedCount) {
            return $provided->normalizedString() === $matched
                ? $provided
                : null;
        }

        $candidate = new Dn(implode(
            ',',
            array_slice(
                $pieces,
                $providedCount - $matchedCount,
            ),
        ));

        return $candidate->normalizedString() === $matched
            ? $candidate
            : null;
    }
}
