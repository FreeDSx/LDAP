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

namespace FreeDSx\Ldap\Ldif\Parser;

use FreeDSx\Ldap\Exception\LdifParseException;
use FreeDSx\Ldap\Exception\LdifUrlException;
use FreeDSx\Ldap\Ldif\Loader\LdifLoaderInterface;
use FreeDSx\Ldap\Ldif\Url\LdifUrlResolverInterface;
use FreeDSx\Ldap\Ldif\Url\RefusingUrlResolver;
use Generator;

use function base64_decode;
use function ltrim;
use function preg_split;
use function strpos;
use function strtolower;
use function substr;

/**
 * Streaming cursor over LDIF lines exposing the shared low-level reading primitives.
 *
 * @api
 *
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
final class LdifLineCursor
{
    private const COMMENT = '#';

    private const SEPARATOR = ':';

    private const URL_MARKER = '<';

    private const CONTINUATION = ' ';

    /**
     * The logical line at the cursor, its folded continuation lines joined.
     */
    private ?string $current = null;

    /**
     * The first physical line of the logical line, which errors quote.
     */
    private ?string $sourceLine = null;

    /**
     * The number of the logical line's first physical line.
     */
    private int $lineNumber = 0;

    private int $linesRead = 0;

    /**
     * @param Generator<int, string> $source
     */
    private function __construct(
        private readonly Generator $source,
        private readonly LdifUrlResolverInterface $urlResolver = new RefusingUrlResolver(),
    ) {
        $this->source->rewind();
        $this->advance();
    }

    /**
     * @param iterable<string> $lines
     */
    public static function forIterable(
        iterable $lines,
        LdifUrlResolverInterface $urlResolver = new RefusingUrlResolver(),
    ): self {
        return new self(
            self::toGenerator($lines),
            $urlResolver,
        );
    }

    public static function forInput(
        string $ldif,
        LdifUrlResolverInterface $urlResolver = new RefusingUrlResolver(),
    ): self {
        $lines = preg_split("/\r\n|\r|\n/", $ldif);

        return self::forIterable(
            $lines === false ? [] : $lines,
            $urlResolver,
        );
    }

    public static function forLoader(
        LdifLoaderInterface $loader,
        LdifUrlResolverInterface $urlResolver = new RefusingUrlResolver(),
    ): self {
        return self::forIterable(
            $loader->load(),
            $urlResolver,
        );
    }

    public function atEnd(): bool
    {
        return $this->current === null;
    }

    public function current(): string
    {
        return $this->current ?? '';
    }

    /**
     * Moves to the next logical line, joining the continuation lines folded into it.
     */
    public function advance(): void
    {
        if (!$this->source->valid()) {
            $this->current = null;
            $this->sourceLine = null;

            return;
        }
        $line = $this->nextPhysicalLine();
        $this->lineNumber = $this->linesRead;
        $this->sourceLine = $line;

        // A comment is discarded whole, and its folded lines are read past rather than held.
        $keepsFolds = !$this->isComment($line);

        // RFC 2849 note 2: a fold may land anywhere, a key included.
        while ($line !== '' && $this->isContinuation()) {
            $folded = substr(
                $this->nextPhysicalLine(),
                1,
            );
            $line .= $keepsFolds ? $folded : '';
        }
        $this->current = $line;
    }

    /**
     * Reads the directive at the cursor.
     *
     * @throws LdifParseException
     */
    public function readDirective(): LdifDirective
    {
        $startLine = $this->lineNumber;
        $startSource = $this->sourceLine;
        $line = $this->current();
        $this->advance();

        $colon = strpos($line, self::SEPARATOR);

        if ($colon === false || $colon === 0) {
            $this->errorAt(
                $startLine,
                $startSource,
                'Expected a "name: value" directive',
            );
        }

        $name = substr($line, 0, $colon);
        $marker = $line[$colon + 1] ?? '';

        if ($marker === self::SEPARATOR) {
            $value = $this->decodeBase64(
                self::valueFrom(
                    $line,
                    $colon + 2,
                ),
                $startLine,
                $startSource,
            );
        } elseif ($marker === self::URL_MARKER) {
            $value = $this->resolveUrl(
                self::valueFrom(
                    $line,
                    $colon + 2,
                ),
                $startLine,
                $startSource,
            );
        } else {
            $value = self::valueFrom(
                $line,
                $colon + 1,
            );
        }

        return new LdifDirective(
            $name,
            $value,
            $startLine,
            $startSource,
        );
    }

    public function isComment(string $line): bool
    {
        return ($line[0] ?? '') === self::COMMENT;
    }

    /**
     * Decodes a value-spec embedded in a directive's value, which carries its own base64 or URL marker.
     *
     * @throws LdifParseException
     */
    public function decodeEmbeddedValue(
        string $spec,
        LdifDirective $directive,
    ): string {
        $payload = self::valueFrom(
            $spec,
            1,
        );

        return match ($spec[0] ?? '') {
            self::SEPARATOR => $this->decodeBase64(
                $payload,
                $directive->position,
                $directive->sourceLine,
            ),
            self::URL_MARKER => $this->resolveUrl(
                $payload,
                $directive->position,
                $directive->sourceLine,
            ),
            default => self::valueFrom(
                $spec,
                0,
            ),
        };
    }

    public function keyOf(string $line): string
    {
        $colon = strpos($line, self::SEPARATOR);

        return $colon === false
            ? ''
            : strtolower(substr($line, 0, $colon));
    }

    /**
     * @throws LdifParseException
     */
    public function error(string $message): never
    {
        $this->errorAt(
            $this->lineNumber,
            $this->sourceLine,
            $message,
        );
    }

    /**
     * @throws LdifParseException
     */
    public function errorAt(
        int $line,
        ?string $sourceLine,
        string $message,
    ): never {
        throw new LdifParseException(
            $message,
            $line,
            $sourceLine,
        );
    }

    /**
     * @throws LdifParseException
     */
    public function errorFor(
        LdifDirective $directive,
        string $message,
    ): never {
        $this->errorAt(
            $directive->position,
            $directive->sourceLine,
            $message,
        );
    }

    /**
     * The value starting at the offset, without the FILL spaces that may precede it (RFC 2849 value-spec).
     */
    private static function valueFrom(
        string $spec,
        int $offset,
    ): string {
        return ltrim(
            substr($spec, $offset),
            ' ',
        );
    }

    private function nextPhysicalLine(): string
    {
        $line = $this->source->current();
        $this->linesRead++;
        $this->source->next();

        return $line;
    }

    /**
     * A continuation line (RFC 2849 §2) begins with a single space.
     */
    private function isContinuation(): bool
    {
        return $this->source->valid()
            && ($this->source->current()[0] ?? '') === self::CONTINUATION;
    }

    /**
     * @param iterable<string> $lines
     * @return Generator<int, string>
     */
    private static function toGenerator(iterable $lines): Generator
    {
        foreach ($lines as $line) {
            yield $line;
        }
    }

    /**
     * @throws LdifParseException
     */
    private function decodeBase64(
        string $raw,
        int $line,
        ?string $sourceLine,
    ): string {
        $decoded = base64_decode($raw, true);

        if ($decoded === false) {
            $this->errorAt(
                $line,
                $sourceLine,
                'A base64-encoded value is not valid',
            );
        }

        return $decoded;
    }

    /**
     * The resolver decides what a URL may name, so its refusal is reported at the line that asked.
     */
    private function resolveUrl(
        string $url,
        int $line,
        ?string $sourceLine,
    ): string {
        try {
            return $this->urlResolver->resolve($url);
        } catch (LdifUrlException $e) {
            $this->errorAt(
                $line,
                $sourceLine,
                $e->getMessage(),
            );
        }
    }
}
