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

namespace FreeDSx\Ldap\Protocol\ServerProtocolHandler;

use FreeDSx\Ldap\Control\Control;
use FreeDSx\Ldap\Control\ControlBag;
use FreeDSx\Ldap\Control\Sorting\SortingControl;
use FreeDSx\Ldap\Control\Sorting\SortingResponseControl;
use FreeDSx\Ldap\Control\Vlv\VlvControl;
use FreeDSx\Ldap\Control\Vlv\VlvResponseControl;
use FreeDSx\Ldap\Exception\OperationException;
use FreeDSx\Ldap\Operation\ResultCode;
use FreeDSx\Ldap\Protocol\LdapMessageRequest;
use FreeDSx\Ldap\Protocol\Queue\Response\Cancellation;
use FreeDSx\Ldap\Protocol\Queue\Response\ResponseStream;
use FreeDSx\Ldap\Schema\Schema;
use FreeDSx\Ldap\Server\Operation\SearchOperationResult;
use FreeDSx\Ldap\Server\Token\TokenInterface;
use FreeDSx\Ldap\Server\Vlv\VlvListWalker;
use FreeDSx\Ldap\Server\Vlv\VlvRefusedException;
use FreeDSx\Ldap\Server\Vlv\VlvRequest;
use FreeDSx\Ldap\Server\Vlv\VlvWindow;

/**
 * Serves a VLV search, returning the window of the sorted list around a target (draft-ietf-ldapext-ldapv3-vlv-09).
 *
 * @internal
 * @author Chad Sikorra <Chad.Sikorra@gmail.com>
 */
readonly class ServerVlvHandler implements ServerProtocolHandlerInterface
{
    use ServerSearchTrait;

    public function __construct(
        private VlvListWalker $walker,
        private Schema $schema,
    ) {}

    /**
     * @inheritDoc
     */
    public function handleRequest(
        LdapMessageRequest $message,
        TokenInterface $token,
    ): ResponseStream {
        $request = $this->getSearchRequestFromMessage($message);
        $this->assertBaseDnProvided($request);
        $this->refuseCriticalPaging($message);
        $vlv = VlvRequest::fromControl($this->vlvControl($message));
        $sortResponse = $this->sortResponseFor($message);

        return $this->windowStream(
            $message,
            $this->walker->walk(
                $request,
                $this->controlsForBackend(
                    $message,
                    $sortResponse,
                ),
                $vlv,
                $token,
            ),
            $sortResponse,
        );
    }

    /**
     * A critical paging control asks for a combination that cannot be performed.
     *
     * @throws OperationException
     */
    private function refuseCriticalPaging(LdapMessageRequest $message): void
    {
        $paging = $message->controls()->get(Control::OID_PAGING);
        if ($paging === null || !$paging->getCriticality()) {
            return;
        }

        throw new OperationException(
            'A VLV search cannot also be paged.',
            ResultCode::PROTOCOL_ERROR,
        );
    }

    /**
     * @throws OperationException
     */
    private function vlvControl(LdapMessageRequest $message): VlvControl
    {
        $control = $message->controls()->get(Control::OID_VLV);
        if (!$control instanceof VlvControl) {
            throw new OperationException(
                'The VLV control was expected, but not received.',
                ResultCode::PROTOCOL_ERROR,
            );
        }

        return $control;
    }

    /**
     * The sort response for the order of the list.
     *
     * @throws OperationException
     */
    private function sortResponseFor(LdapMessageRequest $message): SortingResponseControl
    {
        $sortControl = $this->sortingControl($message);
        if ($sortControl === null) {
            throw new VlvRefusedException(
                ResultCode::SORT_CONTROL_MISSING,
                'A VLV search requires a sort control.',
            );
        }
        $sortResponse = $this->sortResultFor(
            $sortControl,
            $this->schema,
        );

        if ($sortResponse->getResult() !== ResultCode::SUCCESS) {
            $this->refuseUnsortable(
                $sortControl,
                $sortResponse,
            );
        }

        return $sortResponse;
    }

    /**
     * A critical sort fails as unavailable, while a non-critical one fails only the list it cannot order (RFC 2891 §2).
     *
     * @throws OperationException
     */
    private function refuseUnsortable(
        SortingControl $sortControl,
        SortingResponseControl $sortResponse,
    ): never {
        if ($sortControl->getCriticality()) {
            throw new OperationException(
                'The requested sort could not be performed.',
                ResultCode::UNAVAILABLE_CRITICAL_EXTENSION,
                controls: new ControlBag($sortResponse),
            );
        }

        throw new VlvRefusedException(
            $sortResponse->getResult() === ResultCode::INAPPROPRIATE_MATCHING
                ? ResultCode::INAPPROPRIATE_MATCHING
                : ResultCode::UNWILLING_TO_PERFORM,
            'The VLV list cannot be ordered by the requested sort.',
            sortResponse: $sortResponse,
        );
    }

    private function windowStream(
        LdapMessageRequest $message,
        VlvWindow $window,
        SortingResponseControl $sortResponse,
    ): ResponseStream {
        $result = $window->isSizeLimited
            ? SearchResult::makeSizeLimitResult($window->entries)
            : SearchResult::makeSuccessResult($window->entries);

        // A pre-collected, bounded window is bulk-sent without mid-window cancel polling.
        return ResponseStream::of(
            $this->heldUntilWritten(
                $this->buildResponseStream(
                    $result,
                    $message->getMessageId(),
                    new Cancellation(),
                    new VlvResponseControl(
                        offset: $window->targetPosition,
                        count: $window->contentCount,
                        result: ResultCode::SUCCESS,
                    ),
                    $sortResponse,
                ),
                $window->held,
            ),
            SearchOperationResult::success(
                $message,
                $window->entries->count(),
            ),
        );
    }
}
